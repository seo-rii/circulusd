package doctor

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/config"
	"github.com/hancomac/circulusd/internal/conformance"
	"github.com/hancomac/circulusd/internal/conformance/audit"
	"github.com/hancomac/circulusd/internal/conformance/auth"
	"github.com/hancomac/circulusd/internal/conformance/configuration"
	"github.com/hancomac/circulusd/internal/conformance/docker"
	"github.com/hancomac/circulusd/internal/conformance/firecracker"
	"github.com/hancomac/circulusd/internal/conformance/nsjail"
	"github.com/hancomac/circulusd/internal/conformance/state"
)

// TestBaseGatesProduceExactlyTheDoctorRequiredComponents ties the production
// ConformanceProfile to the base (backend-independent) gate producers: for each
// prefix, every component the gate emits must be required by the profile, and every
// profile-required component under that prefix must be produced by the gate. This is
// the guard that keeps internal/doctor and internal/conformance/{state,audit,auth,
// configuration} from drifting: a renamed or dropped component fails here.
//
// Only the prefixes these gates own are checked. The collapsed state.celld
// aggregate (internal/conformance/celld) is intentionally not a profile requirement
// and is produced by a different gate, so it is not part of the state gate's set.
// The other families are covered by
// TestEveryDoctorRequiredComponentHasAProducerOrIsKnownMissing below; the
// object-store.* and effect-recovery.* components have no producer at all yet.
func TestBaseGatesProduceExactlyTheDoctorRequiredComponents(t *testing.T) {
	t.Parallel()

	profile, err := ConformanceProfile(
		config.InstallProfileFull,
		[]config.Backend{config.BackendNsJail, config.BackendDocker},
	)
	if err != nil {
		t.Fatalf("ConformanceProfile() error = %v", err)
	}

	ctx := context.Background()
	families := []struct {
		name     string
		prefix   string
		produced []string
	}{
		{name: "state", prefix: "state.", produced: producedComponents(state.QualifyReport(ctx, nil))},
		{name: "audit", prefix: "audit.", produced: producedComponents(audit.QualifyReport(ctx, nil))},
		{name: "auth", prefix: "auth.", produced: producedComponents(auth.QualifyReport(ctx, nil))},
		{name: "configuration", prefix: "configuration.", produced: producedComponents(configuration.QualifyReport(ctx, nil))},
	}

	for _, family := range families {
		t.Run(family.name, func(t *testing.T) {
			t.Parallel()
			if len(family.produced) == 0 {
				t.Fatalf("%s gate produced no components", family.name)
			}
			// Every produced component is required by the profile and under the prefix.
			for _, component := range family.produced {
				if !strings.HasPrefix(component, family.prefix) {
					t.Errorf("%s gate produced %q outside the %q prefix", family.name, component, family.prefix)
				}
				if !slices.Contains(profile.Required, component) {
					t.Errorf("profile does not require produced component %q", component)
				}
			}
			// Every profile-required component under this prefix is produced.
			for _, required := range profile.Required {
				if !strings.HasPrefix(required, family.prefix) {
					continue
				}
				if !slices.Contains(family.produced, required) {
					t.Errorf("profile requires %q but the %s gate does not produce it", required, family.name)
				}
			}
		})
	}
}

// requiredComponentsWithoutProducer are doctor requirements that no code in
// this repository produces. For profiles that require them,
// `platformctl doctor` reports them NOT_RUN and cannot qualify a host until
// producers exist. A new producer must remove its components from this list.
var requiredComponentsWithoutProducer = []string{
	"effect-recovery.boundary-matrix",
	"gvisor.execution",
	"kata.execution",
	"object-store.bucket-access",
	"object-store.concurrent-cas",
	"object-store.conditional-write",
	"object-store.read-after-write",
	"object-store.restart-persistence",
}

// TestEveryDoctorRequiredComponentHasAProducerOrIsKnownMissing checks every
// component any profile requires against the gates that can produce it, so a
// requirement cannot be added, or a comment cannot claim a producer, without
// one existing. Producers this package cannot import are named by component:
// release.signature (cmd/platformctl), uds.protocol (internal/doctoruds, which
// imports this package) and the workerd.* family (internal/conformance/workerd,
// whose component table is unexported).
func TestEveryDoctorRequiredComponentHasAProducerOrIsKnownMissing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	produced := map[string]string{
		"release.signature": "cmd/platformctl",
		"uds.protocol":      "internal/doctoruds",
	}
	hostProbes, err := HostProbes(HostRequirements{DataDirectory: "/var/lib/circulusd", MinimumFreeBytes: 1, MinimumFreeInodes: 1}, LocalHostSources())
	if err != nil {
		t.Fatalf("HostProbes() error = %v", err)
	}
	for _, probe := range hostProbes {
		produced[probe.Component] = "internal/doctor host probes"
	}
	for gate, report := range map[string]conformance.Report{
		"state": state.QualifyReport(ctx, nil), "audit": audit.QualifyReport(ctx, nil),
		"auth": auth.QualifyReport(ctx, nil), "configuration": configuration.QualifyReport(ctx, nil),
		"nsjail": nsjail.QualifyReport(ctx, nil), "docker": docker.QualifyReport(ctx, nil),
		"firecracker": firecracker.QualifyReport(ctx, nil),
	} {
		for _, component := range producedComponents(report) {
			produced[component] = "internal/conformance/" + gate
		}
	}

	required := make(map[string]struct{})
	for _, profile := range []struct {
		install  config.InstallProfile
		backends []config.Backend
	}{
		{config.InstallProfileLightweight, []config.Backend{config.BackendNsJail}},
		{config.InstallProfileDocker, []config.Backend{config.BackendDocker}},
		{config.InstallProfileFirecracker, []config.Backend{config.BackendFirecracker}},
		{config.InstallProfileGVisor, []config.Backend{config.BackendGVisor}},
		{config.InstallProfileKata, []config.Backend{config.BackendKata}},
		{config.InstallProfileFull, []config.Backend{config.BackendNsJail, config.BackendDocker, config.BackendFirecracker}},
		{config.InstallProfileDevelopment, []config.Backend{config.BackendNsJail, config.BackendDocker}},
	} {
		conformanceProfile, err := ConformanceProfile(profile.install, profile.backends)
		if err != nil {
			t.Fatalf("ConformanceProfile(%s) error = %v", profile.install, err)
		}
		for _, component := range conformanceProfile.Required {
			required[component] = struct{}{}
		}
	}

	missing := make([]string, 0)
	for component := range required {
		if _, found := produced[component]; found || strings.HasPrefix(component, "workerd.") {
			continue
		}
		missing = append(missing, component)
	}
	slices.Sort(missing)
	if !slices.Equal(missing, requiredComponentsWithoutProducer) {
		t.Fatalf("required components without a producer = %q, want exactly %q", missing, requiredComponentsWithoutProducer)
	}
	for _, component := range requiredComponentsWithoutProducer {
		if producer, found := produced[component]; found {
			t.Errorf("%q is listed as missing but %s produces it", component, producer)
		}
	}
}
