//go:build linux

package sessionplan_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/config"
	"github.com/hancomac/circulusd/internal/executiondispatch"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sessionplan"
)

func TestRuntimeOpensOnlySessionsMatchingItsApprovedProfile(t *testing.T) {
	f := newUnkernelFixture(t)
	makePlan := func() sessionplan.Plan {
		t.Helper()
		planner, err := sessionplan.New(f.registry(t), f.policy)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planner.Plan(context.Background(), f.request)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	plan := makePlan()
	// Start from the repository's complete, parser-checked operator example.
	spec, err := os.ReadFile("../../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	_, example, ok := strings.Cut(string(spec), "<!-- spec:config-example:begin -->\n```yaml\n")
	if !ok {
		t.Fatal("config example missing")
	}
	example, _, ok = strings.Cut(example, "\n```")
	if !ok {
		t.Fatal("config example truncated")
	}
	cfg, err := config.Parse(strings.NewReader(example))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Execution.AllowedBackends = append(cfg.Execution.AllowedBackends, config.BackendUnkernel)
	cfg.Executors.Unkernel = config.UnkernelConfiguration{Enabled: true, NodeBinary: "/opt/node", LauncherPath: "/opt/launch.mjs", RuntimeDirectory: "/run/unkernel", KernelPath: "/opt/kernel.wasm", RootfsPath: "/opt/rootfs", SandboxdPath: "/opt/sandboxd", CommandManifestPath: "/opt/commands.json", MemoryMiB: 256, MaxSandboxes: 2}
	profile := executiondispatch.Profile{ResourceDigest: f.policy.ResourceDigest, NetworkDigest: f.policy.NetworkDigest, EffectivePolicyDigest: f.policy.EffectivePolicyDigest, MemoryMiB: 256}
	runtime, err := executiondispatch.NewRuntime(cfg, profile, plan)
	if err != nil {
		t.Fatal(err)
	}
	first, err := runtime.OpenSession(plan)
	if err != nil {
		t.Fatal(err)
	}
	f.request.SessionID = id(t, identity.Session, 6)
	second, err := runtime.OpenSession(makePlan())
	if err != nil {
		t.Fatal(err)
	}
	if first.RouteDigest() == second.RouteDigest() {
		t.Fatal("separate sessions share dispatch route")
	}
	f.policy.NetworkDigest = digest('c')
	if _, err := runtime.OpenSession(makePlan()); !errors.Is(err, executiondispatch.ErrBinding) {
		t.Fatalf("unapproved network policy: %v", err)
	}
	f.policy.NetworkDigest = profile.NetworkDigest
	f.environment.Artifacts.Unkernel.CommandManifestDigest = digest('c')
	f.redigest(t)
	if _, err := runtime.OpenSession(makePlan()); !errors.Is(err, executiondispatch.ErrBinding) {
		t.Fatalf("unapproved guest command manifest: %v", err)
	}
}
