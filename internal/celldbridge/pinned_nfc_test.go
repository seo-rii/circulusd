package celldbridge

import (
	"strings"
	"testing"
)

func TestIdentifierUsesPinnedNFC(t *testing.T) {
	t.Parallel()

	for name, text := range map[string]string{
		"decomposed":                    "é",
		"decomposed 31 combining marks": "a" + strings.Repeat("́", 31),
		// NFC, but x/text NFC inserts U+034F and canonical encoding rejects it.
		"NFC 31 combining marks": "á" + strings.Repeat("́", 30),
	} {
		if validIdentifier(text) {
			t.Errorf("validIdentifier(%s) accepted text that canonical encoding rejects", name)
		}
	}
	if !validIdentifier("café" + strings.Repeat("́", 29)) {
		t.Error("validIdentifier(NFC) = false")
	}
}
