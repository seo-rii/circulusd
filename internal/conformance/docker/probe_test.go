package docker

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/conformance"
)

type fakeProbe struct {
	provenance Provenance
	failID     string
	errorID    string
}

func (probe fakeProbe) Provenance() Provenance { return probe.provenance }

func (probe fakeProbe) RunCheck(_ context.Context, check Check) (CheckOutcome, error) {
	switch check.ID {
	case probe.errorID:
		return CheckOutcome{}, errors.New("probe transport error")
	case probe.failID:
		return CheckOutcome{Passed: false, Detail: "observed a retained capability"}, nil
	default:
		return CheckOutcome{Passed: true}, nil
	}
}

// doctorRequiredDockerComponents is the per-check component set internal/doctor's
// production ConformanceProfile requires for the docker backend (host.nftables-tool
// is a host-probe property, not this sandbox gate). This gate must produce exactly
// this set so the doctor profile cannot require a component nothing emits.
var doctorRequiredDockerComponents = []string{
	"docker.creation",
	"docker.hardening",
	"docker.limits",
	"docker.network-deny",
	"docker.non-root",
	"docker.read-only-rootfs",
	"docker.sandboxd-uds",
	"docker.socket-invisibility",
	"docker.workspace-roundtrip",
}

func index(report conformance.Report) map[string]conformance.Result {
	byComponent := make(map[string]conformance.Result, len(report.Results))
	for _, result := range report.Results {
		byComponent[result.Component] = result
	}
	return byComponent
}

func mustCollect(t *testing.T, report conformance.Report) {
	t.Helper()
	collector := conformance.NewCollector()
	if err := collector.Merge(report); err != nil {
		t.Fatalf("report failed conformance validation: %v", err)
	}
}

func TestQualifyReportReportsInvalidProbeEvidencePerComponent(t *testing.T) {
	t.Parallel()
	// Not a canonical sha256 digest, so the collector rejects every result.
	report := QualifyReport(context.Background(), fakeProbe{provenance: Provenance{Version: "1", BinaryDigest: "sha256:ABCDEF"}})
	checks := RequiredChecks()
	if len(report.Results) != len(checks) {
		t.Fatalf("report has %d results for %d required checks: %+v", len(report.Results), len(checks), report.Results)
	}
	byComponent := make(map[string]conformance.Result, len(report.Results))
	for _, result := range report.Results {
		byComponent[result.Component] = result
	}
	for _, check := range checks {
		result, found := byComponent[check.Component]
		if !found {
			t.Fatalf("component %q is missing from the report", check.Component)
		}
		if result.Status != conformance.Fail || !strings.Contains(result.Reason, "invalid evidence") ||
			!strings.Contains(result.Reason, check.ID) {
			t.Fatalf("component %q = %s %q, want FAIL naming the invalid evidence and the check", check.Component, result.Status, result.Reason)
		}
		if result.Evidence.BinaryDigest != "" {
			t.Fatalf("component %q kept the rejected digest %q", check.Component, result.Evidence.BinaryDigest)
		}
	}
}

func TestQualifyReportWithoutProbeIsUnavailablePerComponent(t *testing.T) {
	t.Parallel()
	report := QualifyReport(context.Background(), nil)
	byComponent := index(report)
	for _, component := range doctorRequiredDockerComponents {
		result, found := byComponent[component]
		if !found {
			t.Fatalf("component %q missing from report", component)
		}
		if result.Status != conformance.Unavailable {
			t.Fatalf("component %q = %s, want UNAVAILABLE", component, result.Status)
		}
		if strings.TrimSpace(result.Reason) == "" {
			t.Fatalf("UNAVAILABLE component %q must carry a reason", component)
		}
	}
	if len(report.Results) != len(doctorRequiredDockerComponents) {
		t.Fatalf("report has %d results, want %d", len(report.Results), len(doctorRequiredDockerComponents))
	}
	mustCollect(t, report)
}

func TestQualifyReportReferenceProbePassesButIsNotPromotable(t *testing.T) {
	t.Parallel()
	report := QualifyReport(context.Background(), fakeProbe{provenance: Provenance{Version: "27.0", Reference: true}})
	for _, result := range report.Results {
		if result.Status != conformance.Pass {
			t.Fatalf("component %q = %s, want PASS", result.Component, result.Status)
		}
		if !result.Evidence.Mock || result.Evidence.Class != conformance.EvidenceClassReferenceOnly {
			t.Fatalf("component %q reference evidence = %+v, want mock reference-only", result.Component, result.Evidence)
		}
	}
	mustCollect(t, report)

	collector := conformance.NewCollector()
	if err := collector.Merge(report); err != nil {
		t.Fatalf("Merge() error = %v", err)
	}
	profile := conformance.Profile{Name: "production", Production: true, Required: doctorRequiredDockerComponents}
	if err := collector.Evaluate(profile); err == nil {
		t.Fatal("production profile accepted a reference/mock Docker report")
	}
}

func TestQualifyReportNonReferenceProbeSatisfiesProductionProfile(t *testing.T) {
	t.Parallel()
	report := QualifyReport(context.Background(), fakeProbe{provenance: Provenance{Version: "27.0", BinaryDigest: "sha256:" + strings.Repeat("ab", 32), Reference: false}})
	for _, result := range report.Results {
		if result.Status != conformance.Pass {
			t.Fatalf("component %q = %s, want PASS", result.Component, result.Status)
		}
		if result.Evidence.Mock || result.Evidence.Class != conformance.EvidenceClassExternal {
			t.Fatalf("component %q evidence = %+v, want external non-mock", result.Component, result.Evidence)
		}
	}

	collector := conformance.NewCollector()
	if err := collector.Merge(report); err != nil {
		t.Fatalf("Merge() error = %v", err)
	}
	profile := conformance.Profile{Name: "production", Production: true, Required: doctorRequiredDockerComponents}
	if err := collector.Evaluate(profile); err != nil {
		t.Fatalf("production profile rejected an external Docker report: %v", err)
	}
}

func TestQualifyReportFailsOnlyTheFailedComponent(t *testing.T) {
	t.Parallel()
	report := QualifyReport(context.Background(), fakeProbe{failID: "cap-drop-no-new-privs"})
	byComponent := index(report)
	failed := byComponent["docker.hardening"]
	if failed.Status != conformance.Fail {
		t.Fatalf("docker.hardening = %s, want FAIL", failed.Status)
	}
	if !strings.Contains(failed.Reason, "cap-drop-no-new-privs") {
		t.Fatalf("reason %q should name the failed check", failed.Reason)
	}
	for component, result := range byComponent {
		if component == "docker.hardening" {
			continue
		}
		if result.Status != conformance.Pass {
			t.Fatalf("component %q = %s, want PASS (a single failed boundary must not mask the others)", component, result.Status)
		}
	}
	mustCollect(t, report)
}

func TestQualifyReportUnavailableOnlyForTheErroredComponent(t *testing.T) {
	t.Parallel()
	report := QualifyReport(context.Background(), fakeProbe{errorID: "network-default-deny"})
	byComponent := index(report)
	errored := byComponent["docker.network-deny"]
	if errored.Status != conformance.Unavailable {
		t.Fatalf("docker.network-deny = %s, want UNAVAILABLE", errored.Status)
	}
	if !strings.Contains(errored.Reason, "network-default-deny") {
		t.Fatalf("reason %q should name the check that could not run", errored.Reason)
	}
	for component, result := range byComponent {
		if component == "docker.network-deny" {
			continue
		}
		if result.Status != conformance.Pass {
			t.Fatalf("component %q = %s, want PASS", component, result.Status)
		}
	}
	mustCollect(t, report)
}

func TestRequiredChecksMatchDoctorComponentSet(t *testing.T) {
	t.Parallel()
	seenID := make(map[string]struct{})
	components := make([]string, 0, len(RequiredChecks()))
	for _, check := range RequiredChecks() {
		if _, duplicate := seenID[check.ID]; duplicate {
			t.Fatalf("duplicate check id %q", check.ID)
		}
		seenID[check.ID] = struct{}{}
		if check.Reference == "" || check.Description == "" {
			t.Fatalf("check %q is missing its SPEC reference or description", check.ID)
		}
		if check.Component == "" {
			t.Fatalf("check %q is missing its conformance component", check.ID)
		}
		components = append(components, check.Component)
	}
	sort.Strings(components)

	want := append([]string(nil), doctorRequiredDockerComponents...)
	sort.Strings(want)
	if len(components) != len(want) {
		t.Fatalf("RequiredChecks produced %d components, want %d", len(components), len(want))
	}
	for i := range want {
		if components[i] != want[i] {
			t.Fatalf("component set drifted from the doctor profile: got %v, want %v", components, want)
		}
	}
}

func TestQualifyReportProbeWithoutBinaryDigestIsNotPromotable(t *testing.T) {
	t.Parallel()
	// The zero Provenance is what a test double returns when it sets nothing.
	report := QualifyReport(context.Background(), fakeProbe{})
	if len(report.Results) == 0 {
		t.Fatal("QualifyReport returned no results")
	}
	required := make([]string, 0, len(report.Results))
	for _, result := range report.Results {
		if result.Status != conformance.Pass {
			t.Fatalf("component %q = %s, want PASS", result.Component, result.Status)
		}
		if result.Evidence.Class != conformance.EvidenceClassReferenceOnly {
			t.Fatalf("component %q evidence = %+v, want reference-only without a binary digest", result.Component, result.Evidence)
		}
		required = append(required, result.Component)
	}
	collector := conformance.NewCollector()
	if err := collector.Merge(report); err != nil {
		t.Fatalf("Merge() error = %v", err)
	}
	profile := conformance.Profile{Name: "production", Production: true, Required: required}
	if err := collector.Evaluate(profile); err == nil {
		t.Fatal("production profile accepted a PASS from a probe that named no binary")
	}
}
