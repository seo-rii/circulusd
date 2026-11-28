package platformapi

import (
	"errors"
	"strings"
	"testing"
)

func TestEventPayloadUsesPinnedNFC(t *testing.T) {
	t.Parallel()

	for name, text := range map[string]string{
		"decomposed":                    "é",
		"decomposed 31 combining marks": "a" + strings.Repeat("́", 31),
		// NFC, but x/text NFC inserts U+034F and canonical encoding rejects it.
		"NFC 31 combining marks": "á" + strings.Repeat("́", 30),
		"invalid UTF-8":          "a\xff",
	} {
		if err := validateEventPayload([]byte(text), 1024); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("validateEventPayload(%s) error = %v, want ErrInvalidRequest", name, err)
		}
	}
	if err := validateEventPayload([]byte("café"+strings.Repeat("́", 29)), 1024); err != nil {
		t.Errorf("validateEventPayload(NFC) error = %v", err)
	}
}
