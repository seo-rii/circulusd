//go:build linux

// Package wasitool runs individual, registered WASI Preview 1 commands.
package wasitool

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/hancomac/circulusd/internal/strictjson"
	"golang.org/x/sys/unix"
)

const (
	InstalledRegistry = "/etc/circulusd/wasi-tools.json"
	maxIO             = 8 << 20
)

var logicalName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

type artifact struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}
type tool struct {
	Name       string   `json:"name"`
	Module     artifact `json:"module"`
	Stdin      bool     `json:"stdin,omitempty"`
	InputFile  string   `json:"inputFile,omitempty"`
	OutputFile string   `json:"outputFile,omitempty"`
}
type registry struct {
	SchemaVersion int      `json:"schemaVersion"`
	Wasmtime      artifact `json:"wasmtime"`
	Tools         []tool   `json:"tools"`
}

func openRegular(path string, limit int64) (*os.File, unix.Stat_t, error) {
	var st unix.Stat_t
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, st, errors.New("expected a canonical absolute file path")
	}
	return openRegularAt(unix.AT_FDCWD, path, limit)
}

func openRegularAt(dir int, path string, limit int64) (*os.File, unix.Stat_t, error) {
	var st unix.Stat_t
	fd, err := unix.Openat(dir, path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, st, err
	}
	f := os.NewFile(uintptr(fd), path)
	if err = unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size <= 0 || st.Size > limit {
		f.Close()
		return nil, st, errors.New("invalid file type or size")
	}
	return f, st, nil
}

// Open each directory by its verified parent's descriptor. Installed aliases
// authorize one image-owned registry; no parent may redirect its pathname.
func openImageRegistry(ctx context.Context, root, relative string, owner uint32) (*os.File, unix.Stat_t, error) {
	var st unix.Stat_t
	if !filepath.IsLocal(relative) || filepath.Clean(relative) != relative || relative == "." {
		return nil, st, errors.New("invalid image registry pathname")
	}
	flags := unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	dir, err := unix.Open(root, flags, 0)
	if err != nil {
		return nil, st, err
	}
	defer func() { _ = unix.Close(dir) }()
	components := strings.Split(relative, "/")
	for i, part := range components {
		if err := context.Cause(ctx); err != nil {
			return nil, st, err
		}
		if err := unix.Fstat(dir, &st); err != nil {
			return nil, st, err
		}
		if st.Uid != owner || st.Mode&0022 != 0 {
			return nil, st, errors.New("unsafe image registry directory ownership or permissions")
		}
		if i == len(components)-1 {
			return openRegularAt(dir, part, 1<<20)
		}
		next, err := unix.Openat(dir, part, flags, 0)
		if err != nil {
			return nil, st, err
		}
		_ = unix.Close(dir)
		dir = next
	}
	return nil, st, errors.New("missing image registry name")
}

func validArtifact(a artifact) bool {
	d, ok := strings.CutPrefix(a.Digest, "sha256:")
	hash, err := hex.DecodeString(d)
	return ok && err == nil && len(hash) == sha256.Size && hex.EncodeToString(hash) == d && filepath.IsAbs(a.Path) && filepath.Clean(a.Path) == a.Path
}

func loadRegistry(ctx context.Context, path, name string, installed bool) (artifact, tool, error) {
	fail := func(err error) (artifact, tool, error) { return artifact{}, tool{}, err }
	if err := context.Cause(ctx); err != nil {
		return fail(err)
	}
	var f *os.File
	var st unix.Stat_t
	var err error
	if installed {
		if path != InstalledRegistry {
			return fail(errors.New("invalid installed WASI registry path"))
		}
		f, st, err = openImageRegistry(ctx, "/", strings.TrimPrefix(InstalledRegistry, "/"), 0)
	} else {
		f, st, err = openRegular(path, 1<<20)
	}
	if err != nil {
		return fail(err)
	}
	defer f.Close()
	if st.Nlink != 1 || st.Mode&0022 != 0 || (st.Uid != 0 && (installed || st.Uid != uint32(os.Geteuid()))) {
		return fail(errors.New("unsafe registry ownership or permissions"))
	}
	b, err := io.ReadAll(io.LimitReader(cancelableReader{ctx, f}, (1<<20)+1))
	if err != nil {
		return fail(err)
	}
	if len(b) > 1<<20 {
		return fail(errors.New("could not read bounded registry"))
	}
	var reg registry
	if err = strictjson.Decode(b, &reg); err != nil {
		return fail(fmt.Errorf("invalid WASI registry: %w", err))
	}
	if reg.SchemaVersion != 1 || !validArtifact(reg.Wasmtime) || len(reg.Tools) == 0 || len(reg.Tools) > 256 {
		return fail(errors.New("invalid WASI registry"))
	}
	seen := map[string]bool{}
	var selected tool
	for _, t := range reg.Tools {
		if !logicalName.MatchString(t.Name) || seen[t.Name] || !validArtifact(t.Module) || t.Stdin && t.InputFile != "" || !validFile(t.InputFile) || !validFile(t.OutputFile) {
			return fail(errors.New("invalid or duplicate registered WASI tool"))
		}
		seen[t.Name] = true
		if t.Name == name {
			selected = t
		}
	}
	if selected.Name == "" {
		return fail(errors.New("WASI tool is not registered"))
	}
	return reg.Wasmtime, selected, nil
}

// Copy to an anonymous sealed file while hashing. The path can be replaced or
// modified after verification without changing the code we actually execute.
func pinned(ctx context.Context, a artifact, limit int64, module bool) (*os.File, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	source, _, err := openRegular(a.Path, limit)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	fd, err := unix.MemfdCreate("circulusd-wasi", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "circulusd-wasi")
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(cancelableReader{ctx, source}, limit+1))
	if err != nil {
		return nil, err
	}
	if n == 0 || n > limit || "sha256:"+hex.EncodeToString(h.Sum(nil)) != a.Digest {
		return nil, errors.New("WASI artifact digest or size mismatch")
	}
	if module {
		var header [8]byte
		if _, err := f.ReadAt(header[:], 0); err != nil || !bytes.Equal(header[:], []byte("\x00asm\x01\x00\x00\x00")) {
			return nil, errors.New("expected a binary WebAssembly core module")
		}
	}
	mode := os.FileMode(0500)
	if module {
		mode = 0400
	}
	if err = f.Chmod(mode); err != nil {
		return nil, err
	}
	if _, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE); err != nil {
		return nil, err
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	ok = true
	return f, nil
}
