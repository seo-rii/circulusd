package extensionregistry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hancomac/circulusd/internal/environment"
)

// Curated versions are uint64 triples. The manifest compiler rejects a range
// component, or a ^/~ upper bound, past that range at install time; the
// registry must reject the same ranges when it loads a signed revision.
func TestNativeRequirementRangeNumericBoundsMatchTheManifestCompiler(t *testing.T) {
	t.Parallel()
	contents, err := os.ReadFile(filepath.Join("..", "..", "packages", "extension-manifest", "fixtures", "version-range-bounds-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Cases []struct {
			Range string `json:"range"`
			Valid bool   `json:"valid"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(contents, &golden); err != nil || len(golden.Cases) == 0 {
		t.Fatalf("fixture: %v", err)
	}
	fixture := newFixture(t)
	for _, test := range golden.Cases {
		revision := cloneSignedRevision(fixture.python).Revision
		revision.NativeRequirements = []environment.Requirement{{PackageID: "python-runtime", Constraint: test.Range}}
		if err := validateCompiledRevision(revision); (err == nil) != test.Valid {
			t.Errorf("validateCompiledRevision(%q) error = %v, want valid %t", test.Range, err, test.Valid)
		}
	}
}
