//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/executor/gvisor"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
	"github.com/hancomac/circulusd/internal/workspace/materialized"
)

func TestLiveGVisorAuthenticatedSpawn(t *testing.T) {
	runsc, rootfs := os.Getenv("CIRCULUSD_GVISOR_RUNSC"), os.Getenv("CIRCULUSD_GVISOR_ROOTFS")
	if runsc == "" && rootfs == "" {
		t.Skip("requires local runsc and rootfs assets")
	}
	dir, err := os.MkdirTemp("/tmp", "gs-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket, manifest, profile := filepath.Join(dir, "sock"), filepath.Join(dir, "commands.json"), filepath.Join(dir, "profile.json")
	scope := sandboxrpc.WorkspaceScope{TenantID: "tenant-one", UserID: "user-one", SessionID: "session-one", WorkspaceID: "workspace-one", Access: "read-write", PinnedRevision: 1, ProjectionGeneration: 2, AuthorizationGeneration: 3, LeaseID: "lease-one", LeaseGeneration: 4}
	envID, err := identity.New(identity.EnvironmentRevision)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	revision, err := gvisor.PrepareRevision(ctx, envID, runsc, rootfs, "/proc/self/exe", map[string]string{"tool": "/bin/busybox"})
	if err != nil {
		t.Fatal(err)
	}
	config := gvisor.Config{SandboxID: testSandboxID, Generation: 7, Workspace: filepath.Join(dir, "work"), RuntimeDirectory: filepath.Join(dir, "state"), RunscPath: runsc, RootfsTar: rootfs, Revision: revision, Binding: scope, MaximumProcesses: 1}
	for _, path := range []string{config.Workspace, config.RuntimeDirectory} {
		if err = os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	config.WorkspaceLimits = materialized.Limits{MaxEntries: 128, MaxTotalBytes: 1 << 20, MaxFileBytes: 1 << 20}
	scan, err := materialized.Scan(t.Context(), config.Workspace, config.WorkspaceLimits)
	if err != nil {
		t.Fatal(err)
	}
	config.WorkspaceDigest = scan.RootDigest()
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(profile, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(manifest, []byte(`{"schemaVersion":1,"commands":[{"name":"tool","path":"/bin/busybox"}]}`), 0400); err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0x31}, 32)
	deps := defaultDependencies()
	deps.readNonce = func(context.Context) ([]byte, error) { return bytes.Clone(nonce), nil }
	var diagnostic bytes.Buffer
	deps.stderr = &diagnostic
	listening := make(chan struct{})
	deps.listen = func(cfg sandboxrpc.ServerConfig) (daemonServer, error) {
		srv, err := sandboxrpc.ListenServer(cfg)
		if err == nil {
			close(listening)
		}
		return srv, err
	}
	done := make(chan struct{})
	var code int
	uid := strconv.Itoa(os.Geteuid())
	go func() {
		defer close(done)
		code = execute(ctx, []string{"--backend", "gvisor", "--gvisor-profile", profile, "--sandbox-id", testSandboxID, "--generation", "7", "--execution-environment-digest", revision.Digest, "--protocol-version", "1", "--command-manifest", manifest, "--command-manifest-owner-uid", uid, "--control-socket", socket, "--allow-client-uid", uid}, deps)
	}()
	defer func() {
		cancel()
		<-done
		if code != 0 {
			t.Errorf("sandboxd exit=%d: %s", code, diagnostic.String())
		}
	}()
	select {
	case <-listening:
	case <-done:
		t.Fatalf("start failed: %s", diagnostic.String())
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	client, err := sandboxrpc.NewClient(sandboxrpc.ClientConfig{SocketPath: socket, ServerUID: uint32(os.Geteuid()), SandboxID: []byte(testSandboxID), SandboxGeneration: 7, OneTimeNonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Ready(ctx); err != nil || client.ProcessContainment() != "gvisor-sandbox" {
		t.Fatalf("ready %s %v", client.ProcessContainment(), err)
	}
	id := func(s string) *v1.OpaqueId { return &v1.OpaqueId{Value: []byte(s)} }
	digest := func(v []byte) *v1.Digest {
		return &v1.Digest{Algorithm: v1.DigestAlgorithm_DIGEST_ALGORITHM_SHA256, Value: v}
	}
	key := sha256.Sum256([]byte("approved tool invocation"))
	d := digest(key[:])
	envBytes, err := hex.DecodeString(strings.TrimPrefix(revision.Digest, "sha256:"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	expiry := uint64(now.Add(20 * time.Second).UnixMilli())
	dispatch := &v1.DispatchPermit{Value: bytes.Repeat([]byte{1}, 32), TenantId: id(scope.TenantID), UserId: id(scope.UserID), SessionId: id(scope.SessionID), TurnId: id("turn-one"), EffectId: id("effect-one"), InvocationId: id("invocation-one"), RequestDigest: d, Service: v1.EffectService_EFFECT_SERVICE_EXECUTOR, Operation: "executor.run", ReplayPolicy: v1.ReplayPolicy_REPLAY_POLICY_IDEMPOTENCY_KEY, ParentOperationId: id("parent-one"), Ordinal: 1, DispatchAttempt: 1, TurnLeaseGeneration: 1, PlacementGeneration: 1, SandboxGeneration: 7, AuthorizationGeneration: scope.AuthorizationGeneration, DeadlineUnixMs: expiry}
	sandbox := &v1.SandboxHandle{SandboxId: id(testSandboxID), Generation: 7, Backend: v1.ExecutionBackend_EXECUTION_BACKEND_GVISOR, ExecutionEnvironmentDigest: digest(envBytes)}
	protection := &v1.WorkspaceProtectionPermit{Value: bytes.Repeat([]byte{2}, 32), TenantId: dispatch.TenantId, UserId: dispatch.UserId, SessionId: dispatch.SessionId, WorkspaceId: id(scope.WorkspaceID), LeaseId: id(scope.LeaseID), InvocationId: dispatch.InvocationId, RequestDigest: d, EffectId: dispatch.EffectId, SandboxId: sandbox.SandboxId, Backend: sandbox.Backend, AccessMode: v1.WorkspaceAccessMode_WORKSPACE_ACCESS_MODE_READ_WRITE, PinnedRevision: scope.PinnedRevision, LeaseGeneration: scope.LeaseGeneration, DispatchAttempt: 1, TurnLeaseGeneration: 1, PlacementGeneration: 1, SandboxGeneration: 7, ProjectionGeneration: scope.ProjectionGeneration, AuthorizationGeneration: scope.AuthorizationGeneration, IssuedAtUnixMs: uint64(now.UnixMilli()), ExpiresAtUnixMs: expiry, MaximumHoldDeadlineUnixMs: expiry, RenewalSequence: 1, EnqueueSequence: 1}
	req := &v1.SpawnProcessRequest{Meta: &v1.RpcRequestMeta{IdempotencyKey: key[:16]}, Sandbox: sandbox, DispatchPermit: dispatch, WorkspaceProtection: protection, InvocationId: dispatch.InvocationId, RequestDigest: d, Executable: "tool", Arguments: []string{"sh", "-c", "echo rpc > output; exit 17"}, TimeoutMs: 5000, OutputLimitBytes: 4096, StdinMode: v1.StdinMode_STDIN_MODE_CLOSED}
	protection.ProjectionGeneration++
	if _, err = client.Spawn(ctx, req); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("stale projection accepted: %v", err)
	}
	protection.ProjectionGeneration--
	spawned, err := client.Spawn(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Wait(ctx, &v1.WaitProcessRequest{Meta: &v1.RpcRequestMeta{IdempotencyKey: key[16:]}, Process: spawned.GetProcess()})
	if err != nil || got.GetResult().GetState() != v1.ProcessLifecycleState_PROCESS_LIFECYCLE_STATE_EXITED || got.GetResult().GetExitCode() != 17 {
		t.Fatalf("wait=%v err=%v", got, err)
	}
	result, err := os.ReadFile(filepath.Join(config.Workspace, "output"))
	if err != nil || string(result) != "rpc\n" {
		t.Fatalf("result=%q err=%v", result, err)
	}
}
