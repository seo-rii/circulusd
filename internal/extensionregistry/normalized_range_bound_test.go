package extensionregistry

import (
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/canonical"
)

// The manifest compiler accepts a range of up to 128 bytes. Normalizing ^ and
// ~ comparators roughly doubles them, and the curated resolver must still
// accept the normalized form of every range the compiler accepts.
func TestRuntimeCompilerAcceptsTheNormalizedFormOfALongManifestRange(t *testing.T) {
	t.Parallel()
	fixture := newFixture(t)
	for _, constraint := range []string{
		strings.TrimSuffix(strings.Repeat("^3.0.0 ", 18), " "),  // 125 bytes, 269 normalized
		strings.TrimSuffix(strings.Repeat("~3.13.0 ", 16), " "), // 127 bytes, 271 normalized
	} {
		t.Run(constraint[:7], func(t *testing.T) {
			normalized, err := normalizeConstraint(constraint)
			if err != nil || len(constraint) > maxConstraintBytesForTest || len(normalized) <= 256 {
				t.Fatalf("fixture range %d bytes normalizes to %d bytes (%v); want a manifest-sized range past 256", len(constraint), len(normalized), err)
			}
			record := cloneSignedRevision(fixture.python)
			record.Revision.NativeRequirements[0].Constraint = constraint
			record.Revision.RevisionDigest = testDigest('f')
			record = fixture.signRecord(t, record.Revision, record.Assessment)
			registry := fixture.registry(t, []SignedRevision{record})
			request := fixture.compileRequest()
			request.Selections = []Selection{{ID: "official/python", Version: "2.0.0"}}
			request.Configuration = canonical.Map{"official/python": canonical.Map{}}
			if _, err := registry.CompileRuntime(request); err != nil {
				t.Fatalf("CompileRuntime(%d-byte range) error = %v", len(constraint), err)
			}
		})
	}
}

// maxConstraintBytesForTest is the manifest compiler's range bound
// (packages/extension-manifest boundedString(…, 128)).
const maxConstraintBytesForTest = 128
