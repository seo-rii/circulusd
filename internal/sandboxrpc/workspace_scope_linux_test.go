//go:build linux

package sandboxrpc

import (
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"testing"
)

func TestGVisorRequiresExactMaterializedWorkspaceBinding(t *testing.T) {
	p := validSpawnRequest("scope", "invocation").WorkspaceProtection
	scope := WorkspaceScope{TenantID: string(p.GetTenantId().GetValue()), UserID: string(p.GetUserId().GetValue()), SessionID: string(p.GetSessionId().GetValue()), WorkspaceID: string(p.GetWorkspaceId().GetValue()), Access: "read-write", PinnedRevision: p.GetPinnedRevision(), ProjectionGeneration: p.GetProjectionGeneration(), AuthorizationGeneration: p.GetAuthorizationGeneration(), LeaseID: string(p.GetLeaseId().GetValue()), LeaseGeneration: p.GetLeaseGeneration()}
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
