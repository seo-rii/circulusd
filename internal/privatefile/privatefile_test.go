//go:build unix

package privatefile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func privateDirectory(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	return directory
}

func TestCreateMakesANewPrivateFileOnly(t *testing.T) {
	directory := privateDirectory(t)
	path := filepath.Join(directory, "report.json")
	file, err := Create(path, "report")
	if err != nil {
		t.Fatal(err)
	}
	if file.Name() != "report" {
		t.Fatalf("file name %q", file.Name())
	}
	file.Close()
	if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("created %v, %v", info, err)
	}
	if _, err := Create(path, "report"); err == nil {
		t.Fatal("replaced an existing file")
	}
	link := filepath.Join(directory, "link.json")
	if err := os.Symlink(filepath.Join(directory, "target.json"), link); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(link, "report"); err == nil {
		t.Fatal("followed a dangling symbolic link")
	}
	if _, err := os.Lstat(filepath.Join(directory, "target.json")); !os.IsNotExist(err) {
		t.Fatal("created the symbolic link's target")
	}
	if _, err := Create("report.json", "report"); !errors.Is(err, ErrRelativePath) {
		t.Fatalf("relative path: %v", err)
	}
	public := t.TempDir()
	if err := os.Chmod(public, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(filepath.Join(public, "report.json"), "report"); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("public parent: %v", err)
	}
}

func TestReadOwnedReadsOnlyPrivateBoundedRegularFiles(t *testing.T) {
	directory := privateDirectory(t)
	write := func(name string, data []byte, mode os.FileMode) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := write("good", []byte("12345"), 0o600)
	if data, err := ReadOwned(good, 5); err != nil || !bytes.Equal(data, []byte("12345")) {
		t.Fatalf("read %q, %v", data, err)
	}
	if _, err := ReadOwned(good, 4); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized: %v", err)
	}
	if _, err := ReadOwned(write("readable", []byte("x"), 0o640), 5); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("group readable: %v", err)
	}
	if _, err := ReadOwned(directory, 5); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("directory: %v", err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadOwned(link, 5); err == nil {
		t.Fatal("followed a symbolic link")
	}
	if err := os.Link(good, filepath.Join(directory, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadOwned(good, 5); !errors.Is(err, ErrNotPrivate) {
		t.Fatalf("hard link: %v", err)
	}
}
