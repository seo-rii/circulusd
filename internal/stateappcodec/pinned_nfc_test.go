package stateappcodec

import (
	"strings"
	"testing"
)

func TestBoundedStringUsesPinnedNFC(t *testing.T) {
	t.Parallel()

	for name, text := range map[string]string{
		"decomposed":                    "é",
		"decomposed 31 combining marks": "a" + strings.Repeat("́", 31),
		// NFC, but x/text NFC inserts U+034F and canonical encoding rejects it.
		"NFC 31 combining marks": "á" + strings.Repeat("́", 30),
	} {
		if value, ok := boundedString(text, 256); ok {
			t.Errorf("boundedString(%s) = %+q, accepted text that canonical encoding rejects", name, value)
		}
	}
	text := "café" + strings.Repeat("́", 29)
	if value, ok := boundedString(text, 256); !ok || value != text {
		t.Errorf("boundedString(NFC) = %+q, %v", value, ok)
	}
}
