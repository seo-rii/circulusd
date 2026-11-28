package authority

import (
	"strings"
	"testing"
)

func TestProtocolTextUsesPinnedNFC(t *testing.T) {
	t.Parallel()

	for name, text := range map[string]string{
		"decomposed":                    "é",
		"decomposed 31 combining marks": "a" + strings.Repeat("́", 31),
		// NFC, but x/text NFC inserts U+034F and canonical encoding rejects it.
		"NFC 31 combining marks": "á" + strings.Repeat("́", 30),
	} {
		if validProtocolText(text, true) {
			t.Errorf("validProtocolText(%s) accepted text that canonical encoding rejects", name)
		}
	}
	if !validProtocolText("café"+strings.Repeat("́", 29), false) {
		t.Error("validProtocolText(NFC) = false")
	}
}
