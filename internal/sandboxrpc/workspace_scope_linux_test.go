//go:build linux

package sandboxrpc

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/sandboxd"
)

func testWorkspaceScope(p *v1.WorkspaceProtectionPermit) WorkspaceScope {
	return WorkspaceScope{
		TenantID: string(p.GetTenantId().GetValue()), UserID: string(p.GetUserId().GetValue()),
		SessionID: string(p.GetSessionId().GetValue()), WorkspaceID: string(p.GetWorkspaceId().GetValue()),
		Access: "read-write", PinnedRevision: p.GetPinnedRevision(), ProjectionGeneration: p.GetProjectionGeneration(),
		AuthorizationGeneration: p.GetAuthorizationGeneration(), LeaseID: string(p.GetLeaseId().GetValue()), LeaseGeneration: p.GetLeaseGeneration(),
	}
}

func TestGVisorRequiresExactMaterializedWorkspaceBinding(t *testing.T) {
	p := validSpawnRequest("scope", "invocation").WorkspaceProtection
	scope := testWorkspaceScope(p)
	if !scope.Valid() || !scope.matches(p) {
		t.Fatal("expected matching binding")
	}
	for _, change := range []func(*WorkspaceScope){func(s *WorkspaceScope) { s.TenantID = "other" }, func(s *WorkspaceScope) { s.UserID = "other" }, func(s *WorkspaceScope) { s.WorkspaceID = "other" }, func(s *WorkspaceScope) { s.SessionID = "other" }, func(s *WorkspaceScope) { s.Access = "read-only" }, func(s *WorkspaceScope) { s.PinnedRevision++ }, func(s *WorkspaceScope) { s.AuthorizationGeneration++ }, func(s *WorkspaceScope) { s.ProjectionGeneration++ }, func(s *WorkspaceScope) { s.LeaseID = "other" }, func(s *WorkspaceScope) { s.LeaseGeneration++ }} {
		changed := scope
		change(&changed)
		if changed.matches(p) {
			t.Fatalf("mismatched scope accepted: %+v", changed)
		}
	}
	scope.Access = "read-only"
	if scope.Valid() {
		t.Fatal("read-only binding with write lease accepted")
	}
	scope.LeaseID = ""
	scope.LeaseGeneration = 0
	p.AccessMode = v1.WorkspaceAccessMode_WORKSPACE_ACCESS_MODE_READ_ONLY
	p.LeaseId = nil
	p.LeaseGeneration = 0
	if !scope.Valid() || !scope.matches(p) {
		t.Fatal("invalid read-only binding")
	}
}

type queuedStartRunner struct {
	*sandboxd.FakeRunner
	availableAt time.Time
}

func (r queuedStartRunner) Start(ctx context.Context, spec sandboxd.RunSpec) (sandboxd.RunningProcess, error) {
	timer := time.NewTimer(time.Until(r.availableAt))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
	return r.FakeRunner.Start(ctx, spec)
}

func TestGVisorQueuedSpawnExpiresBeforeExecution(t *testing.T) {
	t.Parallel()
	for _, permit := range []string{"workspace", "dispatch"} {
		t.Run(permit, func(t *testing.T) {
			t.Parallel()
			request := validSpawnRequest("queued", "invocation")
			request.Sandbox.Backend = v1.ExecutionBackend_EXECUTION_BACKEND_GVISOR
			request.WorkspaceProtection.Backend = request.Sandbox.Backend
			admitted := time.Now()
			expiry := admitted.Add(250 * time.Millisecond)
			if permit == "workspace" {
				request.WorkspaceProtection.ExpiresAtUnixMs = uint64(expiry.UnixMilli())
			} else {
				request.DispatchPermit.DeadlineUnixMs = uint64(expiry.UnixMilli())
			}
			runner := queuedStartRunner{FakeRunner: sandboxd.NewFakeRunner(), availableAt: expiry.Add(100 * time.Millisecond)}
			server, client := startTestTransportWithRunner(t, runner, func(server *Server) {
				server.handler.backend = request.Sandbox.Backend
				server.handler.workspaceScope = testWorkspaceScope(request.WorkspaceProtection)
				// Admit the permit at the start of its lifetime even on a slow test host.
				server.handler.now = func() time.Time { return admitted }
			})
			defer server.Close()
			_, err := client.Spawn(t.Context(), request)
			if connect.CodeOf(err) != connect.CodeDeadlineExceeded || runner.StartCount() != 0 {
				t.Fatalf("queued Spawn returned %v and started %d processes", err, runner.StartCount())
			}
		})
	}
}

func TestKataQueuedSpawnCannotOutliveGeneration(t *testing.T) {
	t.Parallel()
	request := validSpawnRequest("queued-kata", "invocation")
	request.Sandbox.Backend = v1.ExecutionBackend_EXECUTION_BACKEND_KATA
	request.WorkspaceProtection.Backend = request.Sandbox.Backend
	admitted := time.Now()
	cutoff := admitted.Add(250 * time.Millisecond)
	runner := queuedStartRunner{FakeRunner: sandboxd.NewFakeRunner(), availableAt: cutoff.Add(100 * time.Millisecond)}
	server, client := startTestTransportWithRunner(t, runner, func(server *Server) {
		server.handler.backend = request.Sandbox.Backend
		server.handler.workspaceScope = testWorkspaceScope(request.WorkspaceProtection)
		server.handler.workspaceDeadlineUnixMS = cutoff.UnixMilli()
		server.handler.now = func() time.Time { return admitted }
	})
	defer server.Close()
	_, err := client.Spawn(t.Context(), request)
	if connect.CodeOf(err) != connect.CodeDeadlineExceeded || runner.StartCount() != 0 {
		t.Fatalf("queued Kata spawn returned %v and started %d processes", err, runner.StartCount())
	}
}
