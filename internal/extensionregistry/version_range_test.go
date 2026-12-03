package extensionregistry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hancomac/circulusd/internal/environment"
)

// The manifest compiler (packages/extension-manifest) is the install-time
// authority for a native package's version range; the registry must accept
// exactly what it accepts. The fixture's answers are the compiler's.
func TestNativeRequirementRangesMatchTheManifestCompiler(t *testing.T) {
	t.Parallel()
	contents, err := os.ReadFile(filepath.Join("..", "..", "packages", "extension-manifest", "fixtures", "version-ranges-v1.json"))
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
		// The pattern alone states the grammar; normalization must not be
		// what rejects an out-of-grammar range.
		if got := len(test.Range) <= maxConstraintBytes && constraintPattern.MatchString(test.Range); got != test.Valid {
			t.Errorf("grammar(%q) = %t, want %t", test.Range, got, test.Valid)
		}
		revision := cloneSignedRevision(fixture.python).Revision
		revision.NativeRequirements = []environment.Requirement{{PackageID: "python-runtime", Constraint: test.Range}}
		if err := validateCompiledRevision(revision); (err == nil) != test.Valid {
			t.Errorf("validateCompiledRevision(%q) error = %v, want valid %t", test.Range, err, test.Valid)
		}
	}
}
