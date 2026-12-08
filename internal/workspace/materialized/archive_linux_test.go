//go:build linux

package materialized

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestGuestArchiveRoundTrip(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "source")
	if err := os.Mkdir(input, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(input, "tool"), []byte("sample"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("tool", filepath.Join(input, "link")); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	limits := Limits{MaxEntries: 4, MaxFileBytes: 10, MaxTotalBytes: 10}
	before, err := ExportArchive(context.Background(), input, &buf, limits)
	if err != nil {
		t.Fatal(err)
	}
	after, err := ImportArchive(context.Background(), filepath.Join(root, "out"), &buf, limits)
	if err != nil || before.RootDigest() != after.RootDigest() {
		t.Fatalf("roundtrip %v: %s -> %s", err, before.RootDigest(), after.RootDigest())
	}
}

func TestGuestArchiveRejectsInvalidProjectionBeforePublication(t *testing.T) {
	for _, test := range []struct {
		name string
		h    tar.Header
		cut  int
	}{
		{"parent", tar.Header{Name: "../file", Typeflag: tar.TypeReg, Mode: 0644}, 0},
		{"absolute", tar.Header{Name: "/etc/data", Typeflag: tar.TypeReg, Mode: 0644}, 0},
		{"unsafe symlink", tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "../outside", Mode: 0777}, 0},
		{"device", tar.Header{Name: "device", Typeflag: tar.TypeChar, Mode: 0644}, 0},
		{"privileged mode", tar.Header{Name: "file", Typeflag: tar.TypeReg, Mode: 04755}, 0},
		{"missing trailer", tar.Header{Name: "file", Typeflag: tar.TypeReg, Mode: 0644}, 512},
	} {
		t.Run(test.name, func(t *testing.T) {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			if err := tw.WriteHeader(&test.h); err != nil {
				t.Fatal(err)
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(t.TempDir(), "out")
			_, err := ImportArchive(context.Background(), target, bytes.NewReader(buf.Bytes()[:buf.Len()-test.cut]), Limits{MaxEntries: 8, MaxFileBytes: 1, MaxTotalBytes: 10})
			if err == nil {
				t.Fatal("invalid archive accepted")
			}
			if _, err := os.Lstat(target); !os.IsNotExist(err) {
				t.Fatalf("unexpected published tree: %v", err)
			}
		})
	}
}
