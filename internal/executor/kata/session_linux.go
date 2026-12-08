//go:build linux

package kata

import (
	"context"
	"errors"
	"strings"

	"github.com/hancomac/circulusd/internal/environment"
	"github.com/hancomac/circulusd/internal/executor"
	"github.com/hancomac/circulusd/internal/sessionplan"
)

// RunPlan checks the independent operator configuration against the immutable
// signed environment and sandbox policy. The caller owns workspace lease and
// generation admission, and cancels ctx on revocation or idle expiry.
func RunPlan(ctx context.Context, profile Profile, plan sessionplan.Plan, request Request, ready func()) error {
	if err := plan.Validate(); err != nil {
		return err
	}
	if !profile.matchesSession(plan.SessionBinding()) {
		return errors.New("kata: workspace binding differs from the admitted session")
	}

	spec := plan.SandboxSpec()
	rev := plan.Environment()
	if spec.Backend != executor.BackendKata || spec.EnvironmentDigest != profile.EnvironmentDigest || rev.Digest != profile.EnvironmentDigest || rev.Artifacts.Kata == nil || !strings.HasSuffix(profile.Image, "@"+rev.Artifacts.Kata.ImageDigest) ||
		spec.ResourceDigest != profile.ResourceDigest || spec.NetworkDigest != profile.NetworkDigest || spec.EffectivePolicyDigest != profile.EffectivePolicyDigest ||
		spec.Projection != executor.ProjectionMaterializedManifest || spec.SecretExposure != executor.SecretProxyOnly || spec.SandboxProtocolVersion != 1 ||
		(spec.WorkspaceAccess == executor.WorkspaceReadOnly) != profile.ReadOnly || profile.WorkspaceID != plan.SessionBinding().WorkspaceID.String() || profile.WorkspaceClaim == "" {
		return errors.New("kata: operator profile does not match the authorized materialized session plan")
	}
	arch := "amd64"
	if rev.Architecture == environment.ArchitectureAArch64 {
		arch = "arm64"
	}
	if profile.NodeArchitecture != "" && profile.NodeArchitecture != arch {
		return errors.New("kata: node architecture differs from the signed environment")
	}
	profile.NodeArchitecture = arch
	profile.MaxSeconds = min(profile.MaxSeconds, spec.MaximumLifetimeSeconds)
	return Run(ctx, profile, request, ready)
}

func (p Profile) matchesSession(binding sessionplan.SessionBinding) bool {
	return p.Binding.TenantID == binding.TenantID.String() && p.Binding.UserID == binding.UserID.String() && p.Binding.SessionID == binding.SessionID.String() &&
		p.Binding.WorkspaceID == binding.WorkspaceID.String() && p.Binding.AuthorizationGeneration == binding.AuthorizationGeneration
}
