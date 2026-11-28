package canonical

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// NormalizeNFC returns text in Unicode 15.0.0 NFC, matching NormalizeText and
// the TypeScript protocol. It fails closed with ErrInvalidValue when
// the result of golang.org/x/text NFC is not canonically equivalent to text.
//
// x/text inserts U+034F after 30 consecutive non-starters (the stream-safe
// text format), which Unicode NFC and the TypeScript side do not, so the two
// sides would encode the same text differently. x/text NFD inserts U+034F the
// same way, so this case is detected by counting U+034F. The NFD comparison
// rejects any other result that is not canonically equivalent; x/text before
// v0.42.0 produced such results by looking composition pairs up with
// truncated 16-bit keys (golang/go#81028), and the check keeps a regression
// from silently changing persisted text. Both checks run only when NFC
// changed the text. Text that x/text NFC leaves unchanged is NFC
// (TestXTextComposesEveryPrimaryComposite checks that no composition pair is
// lost).
//
// The rejected text includes text that is already NFC, such as U+00E1
// followed by 30 U+0301. Go rejects it both when encoding and when decoding
// bytes that another implementation produced. NormalizeNFC does not validate
// UTF-8.
func NormalizeNFC(text string) (string, error) {
	normalized := NormalizeText(text)
	if normalized == text {
		return text, nil
	}
	if strings.Count(normalized, norm.GraphemeJoiner) != strings.Count(text, norm.GraphemeJoiner) ||
		norm.NFD.String(normalized) != norm.NFD.String(text) {
		return "", fmt.Errorf("%w: x/text NFC result is not canonically equivalent to the text", ErrInvalidValue)
	}
	return normalized, nil
}

// IsCanonicalText reports whether text is valid UTF-8 that Encode accepts as a
// text string unchanged: it is in Unicode 15.0.0 NFC and NormalizeNFC does not
// reject it. Validation outside this package uses it instead of
// golang.org/x/text norm, whose Unicode version follows the module version and
// whose NFC inserts U+034F into text with more than 30 consecutive
// non-starters, text that Encode rejects.
func IsCanonicalText(text string) bool {
	return utf8.ValidString(text) && isNFC(text)
}

// isNFC reports whether NormalizeNFC accepts text unchanged. It is false for
// text that NormalizeNFC rejects, so checks reject that text, never rewrite it.
func isNFC(text string) bool {
	normalized, err := NormalizeNFC(text)
	return err == nil && normalized == text
}
