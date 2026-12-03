package conformance_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/conformance/audit"
	"github.com/hancomac/circulusd/internal/conformance/auth"
)

// TestGateReferencesNameTheSectionThatStatesTheRule checks that the SPEC
// reference a gate attaches to its evidence is the section that states the
// property, not a neighbouring one: the audit hash chain and signed checkpoint
// are the tamper-resistance rules, and durable account credentials belong to
// the authentication model.
func TestGateReferencesNameTheSectionThatStatesTheRule(t *testing.T) {
	document, err := os.ReadFile(filepath.Join("..", "..", "SPEC.md"))
	if err != nil {
		t.Fatalf("read SPEC.md: %v", err)
	}
	heading := func(section string) string {
		t.Helper()
		match := regexp.MustCompile(`(?m)^#{2,5} ` + regexp.QuoteMeta(section) + ` (.+)$`).FindSubmatch(document)
		if match == nil {
			t.Fatalf("SPEC.md has no section %s", section)
		}
		return string(match[1])
	}

	var references []struct{ component, reference, wantTitle string }
	for _, check := range audit.RequiredChecks() {
		references = append(references, struct{ component, reference, wantTitle string }{check.Component, check.Reference, "Tamper resistance"})
	}
	for _, check := range auth.RequiredChecks() {
		references = append(references, struct{ component, reference, wantTitle string }{check.Component, check.Reference, "인증 모델"})
	}
	if len(references) != 3 {
		t.Fatalf("got %d audit and auth checks, want 3", len(references))
	}
	for _, entry := range references {
		section, found := strings.CutPrefix(entry.reference, "SPEC §")
		if !found {
			t.Errorf("%s reference %q does not name a SPEC section", entry.component, entry.reference)
			continue
		}
		if title := heading(section); title != entry.wantTitle {
			t.Errorf("%s cites SPEC §%s (%q), want the section titled %q", entry.component, section, title, entry.wantTitle)
		}
	}
}
