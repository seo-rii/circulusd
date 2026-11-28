package enginegenesis

import (
	"errors"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/canonical"
)

func TestGenesisInputUsesPinnedNFC(t *testing.T) {
	request, _ := actualPiFixture(t)
	if _, _, err := snapshotRequest(request); err != nil {
		t.Fatalf("snapshotRequest(fixture) error = %v", err)
	}
	for name, content := range map[string]string{
		"decomposed":                    "é",
		"decomposed 31 combining marks": "a" + strings.Repeat("́", 31),
		// NFC, but x/text NFC inserts U+034F and canonical encoding rejects it.
		"NFC 31 combining marks": "á" + strings.Repeat("́", 30),
	} {
		candidate := request
		candidate.Input = canonical.Map{"messages": canonical.Array{canonical.Map{"role": "user", "content": content}}}
		if _, _, err := snapshotRequest(candidate); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("snapshotRequest(%s) error = %v, want ErrInvalidRequest", name, err)
		}
	}
}
