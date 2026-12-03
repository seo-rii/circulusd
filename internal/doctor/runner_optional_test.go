package doctor

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/conformance"
)

func TestRunKeepsAProductionReportWithAnOptionalReferencePass(t *testing.T) {
	t.Parallel()

	digest := "sha256:" + strings.Repeat("c", 64)
	pass := func(component string, class conformance.EvidenceClass) Probe {
		return Probe{Component: component, Run: func(context.Context) conformance.Result {
			return conformance.Result{Component: component, Status: conformance.Pass, Evidence: conformance.Evidence{Class: class}}
		}}
	}
	report, err := Run(context.Background(), Plan{
		RunID:              "doctor-optional-1",
		Profile:            conformance.Profile{Name: "production", Production: true, Required: []string{"state.kill-durability"}},
		ConfigDigest:       digest,
		ReleaseDigest:      digest,
		HostID:             "host-optional",
		RunnerBinaryDigest: digest,
		TargetInstanceID:   "optional-instance-1",
		Clock:              time.Now,
		Probes: []Probe{
			pass("state.kill-durability", conformance.EvidenceClassExternal),
			pass("telemetry.optional", conformance.EvidenceClassReferenceOnly),
		},
	})
	if err != nil {
		t.Fatalf("Run() error = %v, want a report", err)
	}
	if !report.ProfileQualified || report.ProductionEligible || report.FailureReason != "" || len(report.Results) != 2 {
		t.Fatalf("Run() report = %+v, want qualified, not production eligible, with both results", report)
	}
	if optional := report.Results[1]; optional.Component != "telemetry.optional" || optional.Status != conformance.Pass ||
		optional.Evidence.Class != conformance.EvidenceClassReferenceOnly {
		t.Fatalf("optional result = %+v, want its reference-only PASS kept", optional)
	}
	if err := validateReport(report); err != nil {
		t.Fatalf("validateReport(Run() report) error = %v", err)
	}
	forged := report
	forged.ProductionEligible = true
	if err := validateReport(forged); err == nil {
		t.Fatal("validateReport() accepted production eligibility with an optional reference-only PASS")
	}
}
