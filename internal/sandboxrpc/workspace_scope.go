package sandboxrpc

import v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"

// WorkspaceScope is the host's binding for the materialized directory mounted
// in a sandbox. A new projection or lease requires a new launch profile.
type WorkspaceScope struct {
	TenantID                string `json:"tenantId"`
	UserID                  string `json:"userId"`
	SessionID               string `json:"sessionId"`
	WorkspaceID             string `json:"workspaceId"`
	Access                  string `json:"access"`
	PinnedRevision          uint64 `json:"pinnedRevision"`
	ProjectionGeneration    uint64 `json:"projectionGeneration"`
	AuthorizationGeneration uint64 `json:"authorizationGeneration"`
	LeaseID                 string `json:"leaseId"`
	LeaseGeneration         uint64 `json:"leaseGeneration"`
}

func (s WorkspaceScope) Valid() bool {
	for _, id := range []string{s.TenantID, s.UserID, s.SessionID, s.WorkspaceID} {
		if !validOpaqueID([]byte(id), 256) {
			return false
		}
	}
	if s.ProjectionGeneration == 0 || s.AuthorizationGeneration == 0 {
		return false
	}
	switch s.Access {
	case "read-only":
		return s.LeaseID == "" && s.LeaseGeneration == 0
	case "read-write":
		return validOpaqueID([]byte(s.LeaseID), 256) && s.LeaseGeneration > 0
	}
	return false
}

func (s WorkspaceScope) matches(p *v1.WorkspaceProtectionPermit) bool {
	return s.TenantID == string(p.GetTenantId().GetValue()) && s.UserID == string(p.GetUserId().GetValue()) && s.SessionID == string(p.GetSessionId().GetValue()) && s.WorkspaceID == string(p.GetWorkspaceId().GetValue()) &&
		s.PinnedRevision == p.GetPinnedRevision() && s.ProjectionGeneration == p.GetProjectionGeneration() && s.AuthorizationGeneration == p.GetAuthorizationGeneration() && s.LeaseID == string(p.GetLeaseId().GetValue()) && s.LeaseGeneration == p.GetLeaseGeneration() &&
		((s.Access == "read-only" && p.GetAccessMode() == v1.WorkspaceAccessMode_WORKSPACE_ACCESS_MODE_READ_ONLY) || (s.Access == "read-write" && p.GetAccessMode() == v1.WorkspaceAccessMode_WORKSPACE_ACCESS_MODE_READ_WRITE))
}

// bindsWorkspace reports whether the backend authenticates one exact host projection at launch.
func bindsWorkspace(backend v1.ExecutionBackend) bool {
	return backend == v1.ExecutionBackend_EXECUTION_BACKEND_GVISOR || backend == v1.ExecutionBackend_EXECUTION_BACKEND_KATA
}
