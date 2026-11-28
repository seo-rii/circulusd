package manifest_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/workspace/manifest"
)

// x/text NFC inserts U+034F after 30 consecutive non-starters, which Unicode
// NFC does not. Canonicalize must reject such names instead of silently
// storing a different path or symlink target.
func TestCanonicalizeRejectsNamesWithoutVerifiableNFC(t *testing.T) {
	t.Parallel()

	names := map[string]string{
		"31 combining marks after a starter":    "a" + strings.Repeat("́", 31),
		"already NFC with 30 combining marks":   "á" + strings.Repeat("́", 30),
		"nested name with long combining marks": "dir/x" + strings.Repeat("̣", 40),
	}
	for name, value := range names {
		t.Run("path/"+name, func(t *testing.T) {
			t.Parallel()

			got, err := manifest.Canonicalize([]manifest.Entry{
				{Path: "dir", Type: manifest.Directory},
				{Path: value, Type: manifest.File, ContentDigest: emptySHA256},
			})
			if !errors.Is(err, manifest.ErrInvalidPath) {
				t.Fatalf("Canonicalize() = %#v, %v; want ErrInvalidPath", got, err)
			}
		})
		t.Run("symlink target/"+name, func(t *testing.T) {
			t.Parallel()

			got, err := manifest.Canonicalize([]manifest.Entry{
				{Path: "dir", Type: manifest.Directory},
				{Path: "link", Type: manifest.Symlink, SymlinkTarget: value},
			})
			if !errors.Is(err, manifest.ErrInvalidSymlink) {
				t.Fatalf("Canonicalize() = %#v, %v; want ErrInvalidSymlink", got, err)
			}
		})
	}
}

func TestCanonicalizeNormalizesDecomposedHangulToNFC(t *testing.T) {
	t.Parallel()

	const (
		decomposed = "한글" // 한글 as conjoining jamo
		composed   = "한글"
	)
	got, err := manifest.Canonicalize([]manifest.Entry{
		{Path: decomposed, Type: manifest.Directory},
		{Path: decomposed + "/" + decomposed + ".txt", Type: manifest.File, ContentDigest: emptySHA256},
		{Path: "link", Type: manifest.Symlink, SymlinkTarget: decomposed + "/" + decomposed + ".txt"},
	})
	if err != nil {
		t.Fatalf("Canonicalize() error = %v", err)
	}
	want := []string{composed, composed + "/" + composed + ".txt", "link"}
	if len(got) != len(want) {
		t.Fatalf("Canonicalize() returned %d entries, want %d", len(got), len(want))
	}
	paths := make(map[string]manifest.Entry, len(got))
	for _, entry := range got {
		paths[entry.Path] = entry
	}
	for _, path := range want {
		if _, ok := paths[path]; !ok {
			t.Fatalf("Canonicalize() paths = %+v, want %q", got, path)
		}
	}
	if target := paths["link"].SymlinkTarget; target != composed+"/"+composed+".txt" {
		t.Fatalf("symlink target = %q, want NFC", target)
	}
}
