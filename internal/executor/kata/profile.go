// Package kata launches sandboxd with a Kubernetes RuntimeClass backed by a
// provisioned Kata Containers handler. Cluster access belongs to executord.
package kata

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
)

// GuestWorkspaceGrant is provisioned before the one-use launch nonce.
// The effective deadline is bounded by the host's protected workspace lease.
type GuestWorkspaceGrant struct {
	Scope          sandboxrpc.WorkspaceScope `json:"scope"`
	DeadlineUnixMS int64                     `json:"deadlineUnixMs"`
}

type Profile struct {
	ProtectionExpiresAtUnixMS int64                     `json:"protectionExpiresAtUnixMs"`
	Binding                   sandboxrpc.WorkspaceScope `json:"binding"`
	NodeArchitecture          string                    `json:"nodeArchitecture,omitempty"`
	ResourceDigest            string                    `json:"resourceDigest"`
	NetworkDigest             string                    `json:"networkDigest"`
	EffectivePolicyDigest     string                    `json:"effectivePolicyDigest"`
	WorkspaceID               string                    `json:"workspaceId,omitempty"`
	WorkspaceClaimUID         string                    `json:"workspaceClaimUid,omitempty"`
	Kubectl                   string                    `json:"kubectl"`
	Kubeconfig                string                    `json:"kubeconfig"`
	Context                   string                    `json:"context"`
	Namespace                 string                    `json:"namespace"`
	RuntimeClass              string                    `json:"runtimeClass"`
	RuntimeClassUID           string                    `json:"runtimeClassUid"`
	Handler                   string                    `json:"handler"`
	NodePool                  string                    `json:"nodePool"`
	Image                     string                    `json:"image"`
	EnvironmentDigest         string                    `json:"environmentDigest"`
	MaxSeconds                uint32                    `json:"maxSeconds"`
	WorkspaceClaim            string                    `json:"workspaceClaim,omitempty"`
	ReadOnly                  bool                      `json:"readOnly"`
}

var label = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
var uid = regexp.MustCompile(`^[a-zA-Z0-9][-a-zA-Z0-9]{0,127}$`)
var digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var image = regexp.MustCompile(`^([a-z0-9][-a-z0-9.:]*/)+[a-z0-9][a-z0-9._-]*@sha256:[0-9a-f]{64}$`)

const nodeLabel = "circulusd.node-restriction.kubernetes.io/kata-pool"

func (p Profile) Validate() error {
	if p.ProtectionExpiresAtUnixMS <= 0 {
		return errors.New("kata: absolute workspace protection expiry required")
	}
	if !p.Binding.Valid() || (p.Binding.Access == "read-only") != p.ReadOnly {
		return errors.New("kata: workspace binding and mount access must match")
	}
	if p.WorkspaceClaim != "" && p.Binding.WorkspaceID != p.WorkspaceID {
		return errors.New("kata: workspace binding differs from the materialized PVC")
	}
	if p.NodeArchitecture != "" && p.NodeArchitecture != "amd64" && p.NodeArchitecture != "arm64" {
		return errors.New("kata: unknown Linux guest architecture")
	}
	for _, path := range []string{p.Kubectl, p.Kubeconfig} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
			return errors.New("kata: kubectl and kubeconfig must be canonical absolute paths")
		}
	}
	if p.Context == "" || strings.IndexByte(p.Context, 0) >= 0 || !label.MatchString(p.Namespace) || !label.MatchString(p.RuntimeClass) || !uid.MatchString(p.RuntimeClassUID) || !label.MatchString(p.NodePool) {
		return errors.New("kata: invalid context, namespace, RuntimeClass identity or node pool")
	}
	switch p.Handler {
	case "kata", "kata-qemu", "kata-clh", "kata-fc", "kata-qemu-snp", "kata-qemu-tdx":
	default:
		return errors.New("kata: expected an explicitly supported Kata CRI handler")
	}
	if !image.MatchString(p.Image) || !digest.MatchString(p.EnvironmentDigest) || p.MaxSeconds == 0 || p.MaxSeconds > 86400 {
		return errors.New("kata: image digest, environment digest and a bounded lifetime are required")
	}
	if !digest.MatchString(p.ResourceDigest) || !digest.MatchString(p.NetworkDigest) || !digest.MatchString(p.EffectivePolicyDigest) {
		return errors.New("kata: missing trusted resource, network or policy identity")
	}
	if p.WorkspaceClaim != "" {
		if _, err := identity.Parse(identity.Workspace, p.WorkspaceID); err != nil || !uid.MatchString(p.WorkspaceClaimUID) {
			return errors.New("kata: expected exact Workspace and PVC identity")
		}
	} else if p.WorkspaceClaimUID != "" || p.WorkspaceID != "" {
		return errors.New("kata: named workspace requires a PVC")
	}
	if p.WorkspaceClaim != "" && !label.MatchString(p.WorkspaceClaim) {
		return errors.New("kata: invalid workspace PVC name")
	}
	return nil
}
