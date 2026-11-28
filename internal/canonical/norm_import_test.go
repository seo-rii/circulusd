package canonical

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// normImportAllowedPackages lists the directories, relative to the module
// root, whose non-test Go files may still import golang.org/x/text/unicode/norm.
var normImportAllowedPackages = []string{
	// This package implements the pinned Unicode 15.0.0 NFC.
	"internal/canonical",
	// generate-unicode15-stream-safe-table.go measures x/text NFC itself.
	"scripts",
	// Owned by separate in-flight changes; they move to IsCanonicalText and
	// NormalizeNFC there and then leave this list.
	"internal/authstate",
	"internal/modelgateway",
}

// TestOnlyCanonicalImportsXTextNorm keeps production code on the pinned NFC
// helpers. golang.org/x/text norm follows the Unicode version of the module
// and its NFC inserts U+034F into text with more than 30 consecutive
// non-starters, so a direct call can validate or rewrite text differently from
// the canonical codec.
func TestOnlyCanonicalImportsXTextNorm(t *testing.T) {
	t.Parallel()

	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	var offenders []string
	scanned := 0
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			name := entry.Name()
			if path != root && (strings.HasPrefix(name, ".") || name == "node_modules" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		scanned++
		for _, spec := range file.Imports {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if imported == "golang.org/x/text/unicode/norm" && !slices.Contains(normImportAllowedPackages, filepath.ToSlash(filepath.Dir(relative))) {
				offenders = append(offenders, relative)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan Go files: %v", err)
	}
	if scanned < 100 {
		t.Fatalf("scanned %d Go files under %s, want the whole module", scanned, root)
	}
	for _, offender := range offenders {
		t.Errorf("%s imports golang.org/x/text/unicode/norm; use canonical.NormalizeNFC or canonical.IsCanonicalText", offender)
	}
}
