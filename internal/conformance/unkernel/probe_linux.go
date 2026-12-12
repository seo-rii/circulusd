//go:build linux

// Package unkernel runs a fixed qualification command in a fresh production
// provider instance. The fixture permits exist only inside that instance.
package unkernel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/executor"
	uk "github.com/hancomac/circulusd/internal/executor/unkernel"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/privatefile"
	"github.com/hancomac/circulusd/internal/strictjson"
	"github.com/hancomac/circulusd/internal/workspace/materialized"
)

// LoadProfile reads a private, operator-supplied qualification fixture.
func LoadProfile(path string) (uk.Config, error) {
	var cfg uk.Config
	data, err := privatefile.ReadOwned(path, 64<<10)
	if err == nil {
		err = strictjson.Decode(data, &cfg)
	}
	return cfg, err
}

// Check exercises both archive directions, the authenticated process channel
// and the guest credentials. The fixture manifest authorizes "sh" as /bin/sh.
func Check(ctx context.Context, config uk.Config) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	p, err := uk.NewProvider(config)
	if err != nil {
		return err
	}
	for _, access := range []executor.WorkspaceAccess{executor.WorkspaceReadWrite, executor.WorkspaceReadOnly} {
		if err := checkProjection(ctx, p, config, access); err != nil {
			return fmt.Errorf("%s: %w", access, err)
		}
	}
	return nil
}

func checkProjection(ctx context.Context, p *uk.Provider, config uk.Config, access executor.WorkspaceAccess) (resultErr error) {
	tenant, err := identity.New(identity.Tenant)
	if err != nil {
		return err
	}
	authority, err := executor.NewLaunchAuthority(tenant, 1)
	if err != nil {
		return err
	}
	spec := executor.SandboxSpec{
		LaunchAuthority: authority, Backend: executor.BackendUnkernel, EnvironmentDigest: config.EnvironmentDigest,
		NetworkDigest: config.NetworkDigest, ResourceDigest: config.ResourceDigest, EffectivePolicyDigest: config.EffectivePolicyDigest,
		SecretExposure: executor.SecretProxyOnly, SandboxProtocolVersion: 1, IdleTimeoutSeconds: 60, MaximumLifetimeSeconds: 120,
		WorkspaceAccess: access, Projection: executor.ProjectionMaterializedManifest,
		Scope: executor.SandboxScope{Kind: executor.ScopeInvocation, Identity: tenant.String()},
	}
	dir, err := os.MkdirTemp(config.RunDir, "probe-")
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, os.RemoveAll(dir)) }()
	in := filepath.Join(dir, "input")
	if err := os.Mkdir(in, 0700); err != nil {
		return err
	}
	var marker [16]byte
	if _, err := rand.Read(marker[:]); err != nil {
		return err
	}
	content := hex.EncodeToString(marker[:])
	if err := os.WriteFile(filepath.Join(in, "marker"), []byte(content), 0600); err != nil {
		return err
	}
	limits := materialized.Limits{MaxEntries: 8, MaxFileBytes: 1024, MaxTotalBytes: 2048}
	var archive bytes.Buffer
	if _, err := materialized.ExportArchive(ctx, in, &archive, limits); err != nil {
		return fmt.Errorf("export initial workspace: %w", err)
	}
	instance, err := p.EnsureWorkspace(ctx, executor.EnsureRequest{Spec: spec, Mode: executor.DeploymentProduction}, &archive)
	if err != nil {
		return fmt.Errorf("boot guest: %w", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer stop()
		resultErr = errors.Join(resultErr, p.Destroy(cleanup, instance.Handle))
	}()
	if err = p.Execute(ctx, instance.Handle, authority, func(ctx context.Context, session *uk.ControlSession) error {
		return checkCommand(ctx, session, content, access)
	}); err != nil {
		return fmt.Errorf("guest process: %w", err)
	}
	if access == executor.WorkspaceReadOnly {
		return nil
	}
	archive.Reset()
	if err = p.FinalizeWorkspace(ctx, instance.Handle, authority, &archive); err != nil {
		return fmt.Errorf("finalize guest workspace: %w", err)
	}
	out := filepath.Join(dir, "result")
	if _, err = materialized.ImportArchive(ctx, out, &archive, limits); err != nil {
		return fmt.Errorf("import final workspace: %w", err)
	}
	got, err := os.ReadFile(filepath.Join(out, "result"))
	if err != nil || string(got) != content {
		return errors.New("guest workspace round-trip mismatch")
	}
	return nil
}

const checkScript = `set -eu
test "$(id -u)" = 1000
test "$(id -g)" = 1000
grep -q '^NoNewPrivs:[[:space:]]*1$' /proc/self/status
test ! -r /run/circulusd/control/control.sock
test "$(uname -m)" = aarch64
test -z "$(awk 'NR>1 && $2=="00000000" {print $1}' /proc/net/route)"
if test "$1" = read-only; then
  grep ' /workspace ' /proc/mounts | grep -q ' ro,'
  if touch result 2>/dev/null || chmod 777 marker 2>/dev/null; then exit 1; fi
  cat marker
else
  cat marker >result
  cat result
fi
echo diagnostic >&2
exit 7`

func checkCommand(ctx context.Context, s *uk.ControlSession, marker string, access executor.WorkspaceAccess) error {
	id := func(v string) *v1.OpaqueId { return &v1.OpaqueId{Value: []byte(v)} }
	meta := func() *v1.RpcRequestMeta {
		var key [32]byte
		rand.Read(key[:])
		return &v1.RpcRequestMeta{IdempotencyKey: key[:]}
	}
	env, err := hex.DecodeString(s.EnvironmentDigest[7:])
	if err != nil {
		return err
	}
	hash := sha256.Sum256([]byte(checkScript))
	digest := &v1.Digest{Algorithm: v1.DigestAlgorithm_DIGEST_ALGORITHM_SHA256, Value: hash[:]}
	now := time.Now()
	expires := uint64(now.Add(time.Minute).UnixMilli())
	permit := &v1.DispatchPermit{Value: meta().IdempotencyKey, TenantId: id("probe-tenant"), UserId: id("probe-user"), SessionId: id("probe-session"),
		TurnId: id("probe-turn"), EffectId: id("probe-effect"), InvocationId: id(marker), RequestDigest: digest, Service: v1.EffectService_EFFECT_SERVICE_EXECUTOR,
		Operation: "executor.run", ReplayPolicy: v1.ReplayPolicy_REPLAY_POLICY_NEVER, DispatchAttempt: 1, TurnLeaseGeneration: 1, PlacementGeneration: 1,
		SandboxGeneration: s.Generation, AuthorizationGeneration: 1, DeadlineUnixMs: expires}
	handle := &v1.SandboxHandle{SandboxId: id(s.SandboxID.String()), Generation: s.Generation, Backend: v1.ExecutionBackend_EXECUTION_BACKEND_UNKERNEL,
		ExecutionEnvironmentDigest: &v1.Digest{Algorithm: v1.DigestAlgorithm_DIGEST_ALGORITHM_SHA256, Value: env}}
	protection := &v1.WorkspaceProtectionPermit{Value: meta().IdempotencyKey, TenantId: permit.TenantId, UserId: permit.UserId, WorkspaceId: id("probe-workspace"),
		LeaseId: id("probe-lease"), InvocationId: permit.InvocationId, RequestDigest: digest, EffectId: permit.EffectId, SessionId: permit.SessionId,
		SandboxId: handle.SandboxId, Backend: handle.Backend, AccessMode: v1.WorkspaceAccessMode_WORKSPACE_ACCESS_MODE_READ_WRITE,
		LeaseGeneration: 1, DispatchAttempt: 1, TurnLeaseGeneration: 1, PlacementGeneration: 1, SandboxGeneration: s.Generation, ProjectionGeneration: 1,
		AuthorizationGeneration: 1, IssuedAtUnixMs: uint64(now.Add(-time.Second).UnixMilli()), ExpiresAtUnixMs: expires, MaximumHoldDeadlineUnixMs: expires, EnqueueSequence: 1}
	if access == executor.WorkspaceReadOnly {
		protection.AccessMode = v1.WorkspaceAccessMode_WORKSPACE_ACCESS_MODE_READ_ONLY
		protection.LeaseId = nil
		protection.LeaseGeneration = 0
		protection.EnqueueSequence = 0
	}
	spawn, err := s.Client.Spawn(ctx, &v1.SpawnProcessRequest{Meta: meta(), Sandbox: handle, DispatchPermit: permit, WorkspaceProtection: protection,
		InvocationId: permit.InvocationId, RequestDigest: digest, Executable: "sh", Arguments: []string{"-c", checkScript, "check-unkernel", string(access)}, TimeoutMs: 20000,
		OutputLimitBytes: 4096, StdinMode: v1.StdinMode_STDIN_MODE_CLOSED})
	if err != nil {
		return err
	}
	stream, err := s.Client.Attach(ctx, &v1.AttachProcessRequest{Meta: meta(), Process: spawn.Process})
	if err != nil {
		return err
	}
	defer stream.Close()
	var stdout, stderr bytes.Buffer
	for stream.Receive() {
		event := stream.Msg()
		stdout.Write(event.GetStdout().GetData())
		stderr.Write(event.GetStderr().GetData())
		if stdout.Len()+stderr.Len() > 4096 {
			return errors.New("guest probe output exceeded limit")
		}
		if exit := event.GetExit(); exit != nil {
			if exit.GetState() != v1.ProcessLifecycleState_PROCESS_LIFECYCLE_STATE_EXITED || exit.GetExitCode() != 7 || exit.GetTimedOut() || exit.GetOutputTruncated() || exit.GetCancelled() || stdout.String() != marker || stderr.String() != "diagnostic\n" {
				return fmt.Errorf("guest identity, network, workspace or process output check failed (exit %d)", exit.GetExitCode())
			}
			return nil
		}
	}
	if err := stream.Err(); err != nil {
		return err
	}
	return errors.New("guest process stream ended without a result")
}
