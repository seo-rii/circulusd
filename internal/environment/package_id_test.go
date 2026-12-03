package environment

import (
	"strings"
	"testing"
)

// The extension manifest and the registry accept native package IDs of up to
// 128 characters, so the resolver must accept and match them too; otherwise
// an installed extension's requirement can never resolve.
func TestResolverAcceptsPackageIDsAsLongAsTheManifestAllows(t *testing.T) {
	t.Parallel()
	for _, length := range []int{64, 65, 128} {
		packageID := strings.Repeat("p", length)
		revision := validRevision(t, "Q", []Package{{ID: packageID, Version: "1.2.3", Digest: testDigest('1')}}, BackendArtifacts{
			NsJail: &NsJailArtifact{RootfsDigest: testDigest('2')},
		})
		resolver, err := NewResolver([]Revision{revision})
		if err != nil {
			t.Fatalf("NewResolver(package ID of %d characters) error = %v", length, err)
		}
		resolved, err := resolver.Resolve(Request{
			Architecture: ArchitectureX8664, RequiredBackends: []Backend{BackendNsJail},
			Requirements: []Requirement{{PackageID: packageID, Constraint: "1.x"}},
		})
		if err != nil || resolved.ID != revision.ID {
			t.Fatalf("Resolve(package ID of %d characters) = %s, %v", length, resolved.ID, err)
		}
	}
	tooLong := validRevision(t, "Q", []Package{{ID: "p", Version: "1.2.3", Digest: testDigest('1')}}, BackendArtifacts{
		NsJail: &NsJailArtifact{RootfsDigest: testDigest('2')},
	})
	tooLong.Packages[0].ID = strings.Repeat("p", 129)
	if _, err := DigestRevision(tooLong); err == nil {
		t.Fatal("DigestRevision(package ID of 129 characters) succeeded")
	}
}
