//go:build linux

package unkernel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/executor"
	"github.com/hancomac/circulusd/internal/executor/contracttest"
	"github.com/hancomac/circulusd/internal/identity"
)

func testConfig(t *testing.T) Config {
	t.Helper()
	digest := "sha256:" + strings.Repeat("1", 64)
	return Config{
		NodeBinary: "/usr/bin/node", LauncherPath: "/opt/unkernel/launch.mjs", RunDir: t.TempDir(),
		KernelPath: "/opt/unkernel/kernel", RootfsPath: "/opt/unkernel/rootfs", SandboxdPath: "/opt/unkernel/sandboxd", CommandManifestPath: "/opt/unkernel/commands.json",
		KernelDigest: digest, RootfsDigest: digest, SandboxdDigest: digest, CommandManifestDigest: digest, EnvironmentDigest: digest, ResourceDigest: digest, NetworkDigest: digest, EffectivePolicyDigest: digest, MemoryMiB: 256,
	}
}

func testSpec(t *testing.T, c Config) (executor.SandboxSpec, identity.ID) {
	t.Helper()
	tenant, err := identity.New(identity.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := executor.NewLaunchAuthority(tenant, 1)
	if err != nil {
		t.Fatal(err)
	}
	return executor.SandboxSpec{
		Backend: executor.BackendUnkernel, LaunchAuthority: auth,
		EnvironmentDigest: c.EnvironmentDigest, ResourceDigest: c.ResourceDigest, NetworkDigest: c.NetworkDigest, EffectivePolicyDigest: c.EffectivePolicyDigest,
		SandboxProtocolVersion: 1, IdleTimeoutSeconds: 30, MaximumLifetimeSeconds: 60, Projection: executor.ProjectionMaterializedManifest,
		Scope: executor.SandboxScope{Kind: executor.ScopeSession, Identity: "example"}, WorkspaceAccess: executor.WorkspaceReadWrite, SecretExposure: executor.SecretProxyOnly,
	}, tenant
}

func newFixture(t *testing.T, c Config) (*Provider, *[]*instance) {
	t.Helper()
	p, err := NewProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	p.probe = func(ctx context.Context, _ Config) error { return ctx.Err() }
	var instances []*instance
	var mu sync.Mutex
	p.start = func(_ context.Context, _ Config, id identity.ID, generation uint64, spec executor.SandboxSpec, archive io.Reader) (*instance, error) {
		dir := t.TempDir()
		file := filepath.Join(dir, "output.tar")
		if err := os.WriteFile(file, []byte("final tree"), 0600); err != nil {
			return nil, err
		}
		vm := &instance{done: make(chan struct{}), directory: dir, session: ControlSession{SandboxID: id, Generation: generation, EnvironmentDigest: spec.EnvironmentDigest}, messages: &launchMessages{}}
		vm.kill = sync.OnceFunc(func() { close(vm.done) })
		vm.cleanup = func() error { return os.RemoveAll(dir) }
		vm.signalExport = func() error { vm.messages.exported = true; vm.kill(); return nil }
		mu.Lock()
		instances = append(instances, vm)
		mu.Unlock()
		return vm, nil
	}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, vm := range instances {
			vm.kill()
		}
	})
	return p, &instances
}

func TestLifecycle(t *testing.T) {
	config := testConfig(t)
	spec, _ := testSpec(t, config)
	contracttest.Run(t, contracttest.Factory{
		New: func(faults executor.FaultInjector) executor.Provider {
			p, _ := newFixture(t, config)
			p.faults = faults
			return p
		},
		Backend: executor.BackendUnkernel, Mode: executor.DeploymentProduction, Spec: spec,
	})
}

func TestCancellationAndWorkspaceFinalization(t *testing.T) {
	c := testConfig(t)
	spec, tenant := testSpec(t, c)
	p, _ := newFixture(t, c)
	ctx := t.Context()
	req := executor.EnsureRequest{Mode: executor.DeploymentProduction, Spec: spec}
	result, err := p.EnsureWorkspace(ctx, req, strings.NewReader("initial archive"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.EnsureWorkspace(ctx, req, strings.NewReader("different archive")); !errors.Is(err, executor.ErrInvalidSpec) {
		t.Fatalf("ambiguous reuse = %v", err)
	}
	entered := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		finished <- p.Execute(ctx, result.Handle, spec.LaunchAuthority, func(operation context.Context, session *ControlSession) error {
			close(entered)
			if session.CacheKey != result.CacheKey || session.Generation != result.Handle.Generation() || session.SandboxID.Kind() != identity.Sandbox {
				return errors.New("bad identity")
			}
			<-operation.Done()
			return operation.Err()
		})
	}()
	<-entered
	var out bytes.Buffer
	if err := p.FinalizeWorkspace(ctx, result.Handle, spec.LaunchAuthority, &out); err == nil {
		t.Fatal("finalized an active lease")
	}
	newAuthority, err := executor.NewLaunchAuthority(tenant, 2)
	if err != nil {
		t.Fatal(err)
	}
	req.Spec.LaunchAuthority = newAuthority
	if _, err = p.EnsureSandbox(ctx, req); err != nil {
		t.Fatal(err)
	}
	if err = <-finished; !errors.Is(err, executor.ErrStaleAuthority) {
		t.Fatalf("operation was not fenced: %v", err)
	}
	if err = p.FinalizeWorkspace(ctx, result.Handle, spec.LaunchAuthority, &out); !errors.Is(err, executor.ErrStaleAuthority) {
		t.Fatalf("old generation finalized: %v", err)
	}
	if err = p.FinalizeWorkspace(ctx, result.Handle, newAuthority, &out); err != nil || out.String() != "final tree" {
		t.Fatalf("finalized = %q,%v", out.String(), err)
	}
	if err = p.Execute(ctx, result.Handle, newAuthority, func(context.Context, *ControlSession) error { return nil }); !errors.Is(err, executor.ErrSandboxStopped) {
		t.Fatalf("final guest admitted operation: %v", err)
	}
	if err = p.Destroy(ctx, result.Handle); err != nil {
		t.Fatal(err)
	}
}

func TestUnconfirmedExportIsDiscarded(t *testing.T) {
	c := testConfig(t)
	spec, _ := testSpec(t, c)
	p, instances := newFixture(t, c)
	r, err := p.EnsureSandbox(t.Context(), executor.EnsureRequest{Mode: executor.DeploymentProduction, Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	vm := (*instances)[0]
	vm.signalExport = func() error { vm.kill(); return nil }
	var output bytes.Buffer
	if err = p.FinalizeWorkspace(t.Context(), r.Handle, spec.LaunchAuthority, &output); err == nil || output.Len() != 0 {
		t.Fatalf("unconfirmed export wrote %d: %v", output.Len(), err)
	}
}

func TestStopInterruptsFinalization(t *testing.T) {
	c := testConfig(t)
	spec, _ := testSpec(t, c)
	p, instances := newFixture(t, c)
	r, err := p.EnsureSandbox(t.Context(), executor.EnsureRequest{Mode: executor.DeploymentProduction, Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	vm := (*instances)[0]
	vm.signalExport = func() error { close(entered); return nil }
	errs := make(chan error, 1)
	go func() { errs <- p.FinalizeWorkspace(t.Context(), r.Handle, spec.LaunchAuthority, new(bytes.Buffer)) }()
	<-entered
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := p.Stop(ctx, r.Handle); err != nil {
		t.Fatal(err)
	}
	if err := <-errs; err == nil {
		t.Fatal("interrupted export succeeded")
	}
}

func TestLaunchRejectsMissingGuestAndRemovesArtifacts(t *testing.T) {
	// Use a short path since the control socket is a filesystem Unix socket.
	dir, err := os.MkdirTemp("", "uk-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	c := testConfig(t)
	c.RunDir = dir
	node := filepath.Join(dir, "fake-node")
	if err := os.WriteFile(node, []byte("#!/bin/sh\nprintf 'READY\\n'\nread ignored <&3\n"), 0700); err != nil {
		t.Fatal(err)
	}
	c.NodeBinary = node
	c.KernelPath = node
	c.RootfsPath = node
	c.SandboxdPath = node
	c.CommandManifestPath = node
	c.LauncherPath = node
	p, err := NewProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := testSpec(t, c)
	if _, err := p.EnsureSandbox(t.Context(), executor.EnsureRequest{Mode: executor.DeploymentProduction, Spec: spec}); err == nil {
		t.Fatal("fake ready without guest handshake was admitted")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("partial launch left artifacts: %v %v", entries, err)
	}
}

func TestConfiguredProfileMustMatch(t *testing.T) {
	c := testConfig(t)
	spec, _ := testSpec(t, c)
	p, instances := newFixture(t, c)
	for _, mutate := range []func(*executor.SandboxSpec){
		func(s *executor.SandboxSpec) { s.ResourceDigest = "sha256:" + strings.Repeat("2", 64) },
		func(s *executor.SandboxSpec) { s.NetworkDigest = "sha256:" + strings.Repeat("3", 64) },
		func(s *executor.SandboxSpec) { s.Projection = executor.ProjectionFUSEExperimental },
		func(s *executor.SandboxSpec) { s.SecretExposure = executor.SecretSandboxEnv },
	} {
		s := spec
		mutate(&s)
		if _, err := p.EnsureSandbox(t.Context(), executor.EnsureRequest{Mode: executor.DeploymentProduction, Spec: s}); !errors.Is(err, executor.ErrInvalidSpec) {
			t.Fatalf("unexpected admit error %v", err)
		}
	}
	if len(*instances) != 0 {
		t.Fatal("started an invalid profile")
	}
}

func TestCapacityReturnsAfterStopWithoutDestroy(t *testing.T) {
	c := testConfig(t)
	c.MaxSandboxes = 1
	p, _ := newFixture(t, c)
	spec, _ := testSpec(t, c)
	req := executor.EnsureRequest{Mode: executor.DeploymentProduction, Spec: spec}
	first, err := p.EnsureSandbox(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	req.Spec.Scope.Identity = "another session"
	if _, err = p.EnsureSandbox(t.Context(), req); !errors.Is(err, executor.ErrUnavailable) {
		t.Fatalf("full host admitted another VM: %v", err)
	}
	if err = p.Stop(t.Context(), first.Handle); err != nil {
		t.Fatal(err)
	}
	second, err := p.EnsureSandbox(t.Context(), req)
	if err != nil || second.Handle == first.Handle {
		t.Fatalf("new sandbox = %v,%v", second, err)
	}
	if err = p.Destroy(t.Context(), first.Handle); err != nil {
		t.Fatal(err)
	}
}

type zeroes struct{}

func (zeroes) Read(data []byte) (int, error) { clear(data); return len(data), nil }

type countWriter struct{ written int64 }

func (counter *countWriter) Write(data []byte) (int, error) {
	counter.written += int64(len(data))
	return len(data), nil
}

func TestExportPipeNeverWritesOverBudget(t *testing.T) {
	for _, length := range []int64{3, maxArchiveBytes, maxArchiveBytes + 1} {
		var dst countWriter
		err := receiveArchive(&dst, io.LimitReader(zeroes{}, length))
		if (length > maxArchiveBytes) != (err != nil) || dst.written != min(length, maxArchiveBytes) {
			t.Fatalf("input %d wrote %d: %v", length, dst.written, err)
		}
	}
}

type pausedWriter struct{ entered, release chan struct{} }

func (w *pausedWriter) Write(data []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(data), nil
}

func TestStagedExportRetainsHostBudget(t *testing.T) {
	c := testConfig(t)
	c.MaxSandboxes = 1
	p, _ := newFixture(t, c)
	s, _ := testSpec(t, c)
	req := executor.EnsureRequest{Mode: executor.DeploymentProduction, Spec: s}
	r, err := p.EnsureSandbox(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	writer := &pausedWriter{entered: make(chan struct{}), release: make(chan struct{})}
	finished := make(chan error, 1)
	go func() { finished <- p.finalize(t.Context(), r.Handle, s.LaunchAuthority, writer) }()
	<-writer.entered
	if err := p.Stop(t.Context(), r.Handle); err != nil {
		t.Fatal(err)
	}
	req.Spec.Scope.Identity = "other projection"
	_, admitErr := p.EnsureSandbox(t.Context(), req)
	close(writer.release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if !errors.Is(admitErr, executor.ErrUnavailable) {
		t.Fatalf("admitted while export still held disk: %v", admitErr)
	}
	if _, err = p.EnsureSandbox(t.Context(), req); err != nil {
		t.Fatal(err)
	}
}

func TestDestroyAuthorizedChecksTheLatestFenceBeforeStopping(t *testing.T) {
	c := testConfig(t)
	spec, tenant := testSpec(t, c)
	p, _ := newFixture(t, c)
	req := executor.EnsureRequest{Mode: executor.DeploymentProduction, Spec: spec}
	first, err := p.EnsureSandbox(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	current, err := executor.NewLaunchAuthority(tenant, 2)
	if err != nil {
		t.Fatal(err)
	}
	req.Spec.LaunchAuthority = current
	reused, err := p.EnsureSandbox(t.Context(), req)
	if err != nil || reused.Handle != first.Handle {
		t.Fatalf("advance = %v,%v", reused, err)
	}
	if err = p.DestroyAuthorized(t.Context(), first.Handle, spec.LaunchAuthority); !errors.Is(err, executor.ErrStaleAuthority) {
		t.Fatalf("stale destroy = %v", err)
	}
	health, err := p.Health(t.Context(), reused.Handle)
	if err != nil || !health.AcceptingWork {
		t.Fatalf("stale destroy affected live VM: %v,%v", health, err)
	}
	if err = p.DestroyAuthorized(t.Context(), reused.Handle, current); err != nil {
		t.Fatal(err)
	}
	if err = p.DestroyAuthorized(t.Context(), reused.Handle, current); err != nil {
		t.Fatalf("retry = %v", err)
	}
	again, err := p.EnsureSandbox(t.Context(), req)
	if err != nil || again.Handle == reused.Handle {
		t.Fatalf("recreated = %v,%v", again, err)
	}
	if err = p.DestroyAuthorized(t.Context(), reused.Handle, current); !errors.Is(err, executor.ErrStaleHandle) {
		t.Fatalf("old VM handle destroy = %v", err)
	}
}

func TestProjectionIOAdmitsOnlyBoundedStaging(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	if validateArchiveSource(reader) == nil || validateArchiveSink(writer) == nil {
		t.Fatal("pipe admitted")
	}
	if validateArchiveSource(io.MultiReader(strings.NewReader("tar"))) == nil || validateArchiveSink(&pausedWriter{}) == nil {
		t.Fatal("unbounded stream admitted")
	}
	file, err := os.CreateTemp(t.TempDir(), "staged-")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err = validateArchiveSink(file); err != nil {
		t.Fatal(err)
	}
	if _, err = file.WriteString("tar"); err != nil {
		t.Fatal(err)
	}
	if validateArchiveSink(file) == nil {
		t.Fatal("nonempty output file admitted")
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if err = validateArchiveSource(file); err != nil {
		t.Fatal(err)
	}
	if err = file.Chmod(0644); err != nil {
		t.Fatal(err)
	}
	if validateArchiveSource(file) == nil {
		t.Fatal("shared staging file admitted")
	}
}

func TestWorkspaceRolloverRetiresOldProjectionBeforeReplacement(t *testing.T) {
	c := testConfig(t)
	c.MaxSandboxes = 1
	spec, tenant := testSpec(t, c)
	p, instances := newFixture(t, c)
	var seeds []string
	start := p.start
	p.start = func(ctx context.Context, c Config, id identity.ID, generation uint64, spec executor.SandboxSpec, archive io.Reader) (*instance, error) {
		seed, err := io.ReadAll(archive)
		if err != nil {
			return nil, err
		}
		seeds = append(seeds, string(seed))
		return start(ctx, c, id, generation, spec, archive)
	}
	req := executor.EnsureRequest{Mode: executor.DeploymentProduction, Spec: spec}
	old, err := p.EnsureWorkspace(t.Context(), req, strings.NewReader("first"))
	if err != nil {
		t.Fatal(err)
	}
	vm := (*instances)[0]
	oldKill := vm.kill
	draining := make(chan struct{})
	// Hold process exit while the replacement request is cancelled.
	vm.kill = sync.OnceFunc(func() { close(draining) })
	defer oldKill()
	newAuthority, err := executor.NewLaunchAuthority(tenant, 2)
	if err != nil {
		t.Fatal(err)
	}
	req.Spec.LaunchAuthority = newAuthority
	cancelled, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := p.EnsureWorkspace(cancelled, req, strings.NewReader("cancelled"))
		result <- err
	}()
	select {
	case <-draining:
	case err := <-result:
		t.Fatalf("replacement returned before stopping first guest: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("previous guest was not stopped")
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled replacement: %v", err)
	}
	if _, err := p.EnsureSandbox(t.Context(), req); err == nil {
		t.Fatal("unseeded caller reused the revoked projection")
	}
	if err := p.DestroyAuthorized(t.Context(), old.Handle, spec.LaunchAuthority); !errors.Is(err, executor.ErrStaleAuthority) {
		t.Fatalf("stale authority during replacement: %v", err)
	}
	oldKill()
	next, err := p.EnsureWorkspace(t.Context(), req, strings.NewReader("second"))
	if err != nil || next.Reused || next.Handle.Generation() <= old.Handle.Generation() {
		t.Fatalf("materialize newer authority: %+v %v", next, err)
	}
	if _, err = os.Stat(vm.directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old private workspace still present: %v", err)
	}
	if len(seeds) != 2 || seeds[0] != "first" || seeds[1] != "second" {
		t.Fatalf("guest initial projections: %v", seeds)
	}
	if _, err = p.EnsureWorkspace(t.Context(), req, strings.NewReader("duplicate")); !errors.Is(err, executor.ErrInvalidSpec) {
		t.Fatalf("same generation replaced a live projection: %v", err)
	}
	if err = p.DestroyAuthorized(t.Context(), old.Handle, spec.LaunchAuthority); !errors.Is(err, executor.ErrStaleHandle) {
		t.Fatalf("old handle affected replacement: %v", err)
	}
	if health, err := p.Health(t.Context(), next.Handle); err != nil || !health.AcceptingWork {
		t.Fatalf("replacement health: %+v, %v", health, err)
	}
}
