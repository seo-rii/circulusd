//go:build linux

package gvisor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hancomac/circulusd/internal/environment"
	"github.com/hancomac/circulusd/internal/sandboxd"
	"github.com/hancomac/circulusd/internal/workspace/materialized"
)

// Runner owns a private verified installation and immutable image shared by one
// sandboxd generation. Each Start creates a new runsc sandbox.
type Runner struct {
	config                           Config
	stage, executable, rootfs, state string
	commands                         map[string]bool
	mu                               sync.Mutex
	active                           map[*process]bool
	closed                           bool
	cleanupErr                       error
}

func NewRunner(ctx context.Context, config Config, commands map[string]string, authority sandboxd.LaunchAuthority, environmentDigest string) (*Runner, error) {
	if ctx == nil {
		return nil, errors.New("gvisor: missing launch context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if os.Geteuid() == 0 {
		return nil, errors.New("gvisor: start sandboxd as an unprivileged service account")
	}
	if authority.SandboxID == "" || authority.Generation == 0 || authority.SandboxID != config.SandboxID || authority.Generation != config.Generation {
		return nil, errors.New("gvisor: sandbox generation differs from launch profile")
	}
	revisionDigest, err := environment.DigestRevision(config.Revision)
	artifact := config.Revision.Artifacts.GVisor
	if err != nil || artifact == nil || revisionDigest != environmentDigest || config.Revision.Digest != environmentDigest || config.Revision.Architecture != nativeArchitecture() {
		return nil, errors.New("gvisor: invalid environment revision, digest or native architecture")
	}
	sandboxdDigest, err := binaryDigest(ctx, "/proc/self/exe")
	if err != nil || sandboxdDigest != config.Revision.SandboxdDigest {
		return nil, errors.New("gvisor: supervisor executable digest mismatch")
	}
	seccomp, filesystem, err := policyPins(artifact.RuntimeDigest)
	if err != nil || config.Revision.SeccompProfileDigest != seccomp || config.Revision.FilesystemPolicyDigest != filesystem {
		return nil, errors.New("gvisor: unsupported environment enforcement policy")
	}
	if !config.Binding.Valid() || config.MaximumProcesses < 1 || config.MaximumProcesses > 64 {
		return nil, errors.New("gvisor: invalid profile or environment digest")
	}
	digest, err := manifestDigest(commands)
	if err != nil || digest != artifact.CommandManifestDigest {
		return nil, errors.New("gvisor: command manifest digest mismatch")
	}
	for _, dir := range []string{config.Workspace, config.RuntimeDirectory} {
		if err := checkPath(dir, true, true); err != nil {
			return nil, err
		}
	}
	initial, err := materialized.Scan(ctx, config.Workspace, config.WorkspaceLimits)
	if err != nil {
		return nil, err
	}
	if initial.RootDigest() != config.WorkspaceDigest {
		return nil, errors.New("gvisor: workspace differs from the authorized materialized manifest")
	}
	if overlap(config.Workspace, config.RuntimeDirectory) || overlap(config.Workspace, config.RootfsTar) || overlap(config.Workspace, filepath.Dir(config.RunscPath)) {
		return nil, errors.New("gvisor: workspace overlaps a trusted runtime path")
	}
	stage, err := os.MkdirTemp(config.RuntimeDirectory, "g-")
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			_ = os.RemoveAll(stage)
		}
	}()
	r := &Runner{
		config: config, stage: stage,
		executable: filepath.Join(stage, "runsc"),
		rootfs:     filepath.Join(stage, "fs"),
		state:      filepath.Join(stage, "s"),
		commands:   map[string]bool{},
		active:     map[*process]bool{},
	}
	for _, dir := range []string{r.rootfs, r.state} {
		if err = os.Mkdir(dir, 0700); err != nil {
			return nil, err
		}
	}
	runtimePin, err := installation(ctx, config.RunscPath, stage)
	if err != nil {
		return nil, err
	}
	if runtimePin != artifact.RuntimeDigest {
		return nil, errors.New("gvisor: runtime digest mismatch")
	}
	rootfsPin, err := archive(ctx, config.RootfsTar, r.rootfs)
	if err != nil {
		return nil, err
	}
	if rootfsPin != artifact.RootfsDigest {
		return nil, errors.New("gvisor: rootfs digest mismatch")
	}
	for name, exe := range commands {
		if _, err := sandboxd.ParseCommandName(name); err != nil {
			return nil, err
		}
		if !path.IsAbs(exe) || path.Clean(exe) != exe || exe == "/" {
			return nil, errors.New("gvisor: invalid guest executable")
		}
		for _, volume := range []string{"/proc", "/dev", "/sys", "/tmp", "/workspace"} {
			if overlap(exe, volume) {
				return nil, errors.New("gvisor: command is outside immutable image")
			}
		}
		info, err := os.Stat(filepath.Join(r.rootfs, exe))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			return nil, fmt.Errorf("gvisor: image lacks executable %q", exe)
		}
		r.commands[exe] = true
	}
	for _, v := range []string{"dev", "proc", "tmp", "workspace"} {
		info, err := os.Stat(filepath.Join(r.rootfs, v))
		if err != nil || !info.IsDir() {
			return nil, fmt.Errorf("gvisor: image lacks mount point /%s", v)
		}
	}
	ready = true
	return r, nil
}

func (*Runner) ProcessContainment() sandboxd.ProcessContainment {
	return sandboxd.ProcessContainmentGVisor
}

func (r *Runner) flags() []string {
	return []string{"--root=" + r.state, "--platform=systrap", "--rootless=true", "--ignore-cgroups=true", "--network=none", "--directfs=false", "--host-uds=none", "--host-fifo=none", "--overlay2=none"}
}

func (r *Runner) Start(ctx context.Context, spec sandboxd.RunSpec) (sandboxd.RunningProcess, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.closed || r.cleanupErr != nil || len(r.active) >= r.config.MaximumProcesses {
		return nil, errors.New("gvisor: runner is closed, quarantined or full")
	}
	if !r.commands[spec.ExecutablePath] || path.Clean(spec.WorkingDirectory) != spec.WorkingDirectory ||
		(spec.WorkingDirectory != "/workspace" && !strings.HasPrefix(spec.WorkingDirectory, "/workspace/")) {
		return nil, errors.New("gvisor: unapproved executable or guest working directory")
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	id := "c" + hex.EncodeToString(nonce[:])
	bundle, err := os.MkdirTemp(r.stage, "b-")
	if err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started {
			_ = os.RemoveAll(bundle)
		}
	}()
	data, err := json.Marshal(r.ociSpec(spec))
	if err != nil {
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(bundle, "config.json"), data, 0600); err != nil {
		return nil, err
	}
	host, err := sandboxd.StartRuntimeProcess(ctx, sandboxd.RunSpec{ExecutablePath: r.executable, Arguments: append(r.flags(), "run", "--bundle="+bundle, id), WorkingDirectory: bundle, StdinMode: spec.StdinMode, Environment: []string{"HOME=" + r.stage}})
	if err != nil {
		return nil, err
	}
	p := &process{RuntimeProcess: host, r: r, id: id, hostDone: make(chan struct{}), done: make(chan struct{})}
	r.active[p] = true
	go p.reap(bundle)
	started = true
	return p, nil
}

type object = map[string]any

func (r *Runner) ociSpec(spec sandboxd.RunSpec) object {
	access := "ro"
	if r.config.Binding.Access == "read-write" {
		access = "rw"
	}
	namespaces := []object{}
	for _, ns := range []string{"pid", "network", "ipc", "uts", "mount"} {
		namespaces = append(namespaces, object{"type": ns})
	}
	caps := object{}
	for _, name := range []string{"bounding", "effective", "inheritable", "permitted", "ambient"} {
		caps[name] = []string{}
	}
	limits := []object{}
	for _, v := range []struct {
		name string
		size int
	}{{"RLIMIT_NOFILE", 256}, {"RLIMIT_FSIZE", 64 << 20}, {"RLIMIT_CORE", 0}, {"RLIMIT_NPROC", 128}} {
		limits = append(limits, object{"type": v.name, "soft": v.size, "hard": v.size})
	}
	return object{
		"ociVersion": "1.0.2",
		"hostname":   "circulus",
		"root":       object{"path": r.rootfs, "readonly": true},
		"process": object{
			"terminal":        false,
			"user":            object{"uid": 0, "gid": 0},
			"args":            append([]string{spec.ExecutablePath}, spec.Arguments...),
			"env":             []string{"HOME=/workspace", "LANG=C.UTF-8", "PATH=/usr/local/bin:/usr/bin:/bin", "TMPDIR=/tmp"},
			"cwd":             spec.WorkingDirectory,
			"noNewPrivileges": true,
			"capabilities":    caps,
			"rlimits":         limits,
		},
		"linux": object{"namespaces": namespaces},
		"mounts": []object{
			{"destination": "/proc", "type": "proc", "source": "proc", "options": []string{"nosuid", "nodev", "noexec"}},
			{"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "nodev", "noexec", "mode=1777", "size=16777216"}},
			{"destination": "/workspace", "type": "bind", "source": r.config.Workspace, "options": []string{"bind", access, "nosuid", "nodev", "noexec"}},
		}}
}

type process struct {
	sandboxd.RuntimeProcess
	r        *Runner
	id       string
	done     chan struct{}
	hostDone chan struct{}
	result   sandboxd.RunResult
	control  sync.Mutex
	exited   bool
}

func (r *Runner) admin(ctx context.Context, args ...string) error {
	helper, err := sandboxd.StartRuntimeProcess(ctx, sandboxd.RunSpec{ExecutablePath: r.executable, Arguments: append(r.flags(), args...), WorkingDirectory: r.stage, Environment: []string{"HOME=" + r.stage}})
	if err != nil {
		return err
	}
	_ = helper.Stdin().Close()
	var streams sync.WaitGroup
	for _, stream := range []io.ReadCloser{helper.Stdout(), helper.Stderr()} {
		streams.Add(1)
		go func() { defer streams.Done(); defer stream.Close(); _, _ = io.Copy(io.Discard, stream) }()
	}
	done := make(chan sandboxd.RunResult, 1)
	go func() { done <- helper.Wait() }()
	var result sandboxd.RunResult
	select {
	case result = <-done:
	case <-ctx.Done():
		_ = helper.KillRuntimeLeader()
		result = <-done
	}
	helper.Release()
	streams.Wait()
	if result.ExitCode != 0 || result.Error != "" {
		return fmt.Errorf("gvisor: runsc %s exited %d", args[0], result.ExitCode)
	}
	return nil
}

func (p *process) reap(bundle string) {
	result := p.RuntimeProcess.Wait()
	close(p.hostDone)
	p.control.Lock()
	p.exited = true
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	err := p.r.admin(ctx, "delete", "--force", p.id)
	cancel()
	if err == nil {
		err = os.RemoveAll(bundle)
	}
	p.control.Unlock()
	if err != nil {
		result.Error = "gvisor: failed to remove runtime sandbox"
	}
	p.r.mu.Lock()
	delete(p.r.active, p)
	p.r.cleanupErr = errors.Join(p.r.cleanupErr, err)
	p.result = result
	close(p.done)
	p.r.mu.Unlock()
}

func (p *process) Wait() sandboxd.RunResult { <-p.done; return p.result }
func (p *process) SignalGroup(signal sandboxd.ProcessSignal) error {
	var name string
	switch signal {
	case sandboxd.SignalInterrupt:
		name = "INT"
	case sandboxd.SignalTerminate:
		name = "TERM"
	case sandboxd.SignalCancel, sandboxd.SignalKill:
		name = "KILL"
	default:
		return sandboxd.ErrInvalidSignal
	}
	p.control.Lock()
	defer p.control.Unlock()
	if p.exited {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// A signal may arrive before runsc creates its state. Retry only inside
	// this invocation's private id and bounded cancellation window.
	for ctx.Err() == nil {
		if err := p.r.admin(ctx, "kill", "--all", p.id, name); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
		case <-p.hostDone:
			return nil
		case <-time.After(25 * time.Millisecond):
		}
	}
	// If startup never registered the guest, stop the attached runsc process.
	// reap force-deletes any state it managed to create before reporting exit.
	if name == "KILL" {
		return p.KillRuntimeLeader()
	}
	return ctx.Err()
}

// Close fences new launches, cancels running containers, and erases verified
// assets only after runsc confirms every container has been removed.
func (r *Runner) Close() error {
	r.mu.Lock()
	r.closed = true
	var live []*process
	for p := range r.active {
		live = append(live, p)
	}
	r.mu.Unlock()
	var wg sync.WaitGroup
	for _, p := range live {
		wg.Add(1)
		go func() { defer wg.Done(); _ = p.SignalGroup(sandboxd.SignalKill) }()
	}
	wg.Wait()
	deadline, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, p := range live {
		select {
		case <-p.done:
		case <-deadline.Done():
			return fmt.Errorf("gvisor: sandbox cleanup timed out; preserved %s", r.stage)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cleanupErr != nil {
		return fmt.Errorf("gvisor: preserved %s: %w", r.stage, r.cleanupErr)
	}
	return os.RemoveAll(r.stage)
}
