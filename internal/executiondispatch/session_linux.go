//go:build linux

// Package executiondispatch connects signed session plans to a private Unkernel
// provider and the broker's single-start protocol for executor.run.
package executiondispatch

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/config"
	"github.com/hancomac/circulusd/internal/environment"
	"github.com/hancomac/circulusd/internal/executor"
	"github.com/hancomac/circulusd/internal/executor/unkernel"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sessionplan"
)

var ErrBinding = errors.New("execution dispatch: command, workspace or session authority mismatch")

// Session binds one signed plan to the provider shared by its approved profile.
type Session struct {
	plan     sessionplan.Plan
	provider *unkernel.Provider
	route    broker.Digest
}

// Profile is supplied independently of the session by trusted composition.
// It identifies the operator-approved offline, no-NIC launch policy that was
// evaluated at this memory limit.
type Profile struct {
	ResourceDigest        string
	NetworkDigest         string
	EffectivePolicyDigest string
	MemoryMiB             uint32
}

func (profile Profile) accepts(spec executor.SandboxSpec, local config.UnkernelConfiguration) bool {
	return profile.MemoryMiB == local.MemoryMiB && profile.ResourceDigest == spec.ResourceDigest &&
		profile.NetworkDigest == spec.NetworkDigest && profile.EffectivePolicyDigest == spec.EffectivePolicyDigest
}

type Runtime struct {
	provider          *unkernel.Provider
	local             config.UnkernelConfiguration
	profile           Profile
	environmentDigest string
}

// NewRuntime creates one provider per approved installation/profile. The seed
// plan supplies an environment already verified by signed extension compilation.
// OpenSession attaches further matching sessions to the same capacity and
// generation fences without opening another provider.
func NewRuntime(configuration config.Configuration, profile Profile, plan sessionplan.Plan) (*Runtime, error) {
	if err := configuration.Validate(); err != nil {
		return nil, err
	}
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	spec := plan.SandboxSpec()
	rev := plan.Environment()
	asset := rev.Artifacts.Unkernel
	local := configuration.Executors.Unkernel
	if !profile.accepts(spec, local) || !local.Enabled || spec.Backend != executor.BackendUnkernel || rev.Architecture != environment.ArchitectureAArch64 || asset == nil {
		return nil, ErrBinding
	}
	policy := unkernel.Config{
		NodeBinary: local.NodeBinary, LauncherPath: local.LauncherPath, RunDir: local.RuntimeDirectory,
		KernelPath: local.KernelPath, RootfsPath: local.RootfsPath, SandboxdPath: local.SandboxdPath, CommandManifestPath: local.CommandManifestPath,
		KernelDigest: asset.KernelDigest, RootfsDigest: asset.RootfsDigest, SandboxdDigest: rev.SandboxdDigest, CommandManifestDigest: asset.CommandManifestDigest,
		EnvironmentDigest: rev.Digest, ResourceDigest: profile.ResourceDigest, NetworkDigest: profile.NetworkDigest, EffectivePolicyDigest: profile.EffectivePolicyDigest, MemoryMiB: local.MemoryMiB, MaxSandboxes: local.MaxSandboxes,
	}
	provider, err := unkernel.NewProvider(policy)
	if err != nil {
		return nil, err
	}
	return &Runtime{provider: provider, local: local, profile: profile, environmentDigest: rev.Digest}, nil
}

func (r *Runtime) OpenSession(plan sessionplan.Plan) (*Session, error) {
	if r == nil || r.provider == nil {
		return nil, ErrBinding
	}
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	spec := plan.SandboxSpec()
	if !r.profile.accepts(spec, r.local) || spec.Backend != executor.BackendUnkernel || spec.EnvironmentDigest != r.environmentDigest {
		return nil, ErrBinding
	}
	local := r.local
	route, err := digest("circulusd.unkernel.session-route", canonical.Map{
		"runtimeRevisionDigest": plan.SessionBinding().RuntimeRevisionDigest, "cacheKey": plan.CacheKey().String(),
		"guestMemoryMiB": uint64(local.MemoryMiB), "nodeBinary": local.NodeBinary, "launcherPath": local.LauncherPath,
	})
	if err != nil {
		return nil, err
	}
	return &Session{plan: plan, provider: r.provider, route: route}, nil
}

func (s *Session) RouteDigest() broker.Digest { return s.route }

// Guest is issued from an authenticated handshake following materialization.
// Its exported diagnostics do not grant raw sandbox RPC access.
type Guest struct {
	session *Session
	id      identity.ID
	handle  executor.SandboxHandle
}

func (g Guest) SandboxID() identity.ID { return g.id }
func (g Guest) Generation() uint64     { return g.handle.Generation() }

func (g Guest) FinalizeWorkspace(ctx context.Context, out io.Writer) error {
	if g.session == nil || ctx == nil {
		return ErrBinding
	}
	return g.session.provider.FinalizeWorkspace(ctx, g.handle, g.session.plan.SandboxSpec().LaunchAuthority, out)
}

func (g Guest) Destroy(ctx context.Context) error {
	if g.session == nil || ctx == nil {
		return ErrBinding
	}
	return g.session.provider.DestroyAuthorized(ctx, g.handle, g.session.plan.SandboxSpec().LaunchAuthority)
}

// Materialize seeds a fresh guest with the Workspace-authorized projection.
// Register its ID and generation with the Workspace authority before dispatch.
func (s *Session) Materialize(ctx context.Context, archive io.Reader) (Guest, error) {
	if s == nil || ctx == nil {
		return Guest{}, ErrBinding
	}
	req, err := s.plan.EnsureRequest()
	if err != nil {
		return Guest{}, err
	}
	ensured, err := s.provider.EnsureWorkspace(ctx, req, archive)
	if err != nil {
		return Guest{}, err
	}
	guest := Guest{session: s, handle: ensured.Handle}
	err = s.provider.Execute(ctx, ensured.Handle, req.Spec.LaunchAuthority, func(_ context.Context, control *unkernel.ControlSession) error {
		if control.CacheKey != s.plan.CacheKey() {
			return ErrBinding
		}
		guest.id = control.SandboxID
		return nil
	})
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return Guest{}, errors.Join(err, guest.Destroy(cleanup))
	}
	return guest, nil
}

func digest(domain string, value canonical.Map) (broker.Digest, error) {
	var out broker.Digest
	text, err := canonical.StructuredDigest(domain, 1, value)
	if err != nil {
		return out, err
	}
	n, err := hex.Decode(out[:], []byte(strings.TrimPrefix(text, "sha256:")))
	if err != nil || n != len(out) {
		return broker.Digest{}, fmt.Errorf("execution dispatch: invalid structured digest")
	}
	return out, nil
}
