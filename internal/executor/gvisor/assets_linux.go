//go:build linux

// Package gvisor runs each sandboxd tool invocation in a separate rootless
// runsc sandbox. Only the pinned image and its private workspace are mounted.
package gvisor

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/environment"
	"github.com/hancomac/circulusd/internal/privatefile"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
	"github.com/hancomac/circulusd/internal/strictjson"
	"github.com/hancomac/circulusd/internal/workspace/materialized"
)

type Config struct {
	SandboxID        string                    `json:"sandboxId"`
	Generation       uint64                    `json:"generation"`
	RunscPath        string                    `json:"runscPath"`
	RuntimeDirectory string                    `json:"runtimeDirectory"`
	RootfsTar        string                    `json:"rootfsTar"`
	WorkspaceDigest  string                    `json:"workspaceDigest"`
	WorkspaceLimits  materialized.Limits       `json:"workspaceLimits"`
	Workspace        string                    `json:"workspace"`
	Binding          sandboxrpc.WorkspaceScope `json:"binding"`
	Revision         environment.Revision      `json:"revision"`
	MaximumProcesses int                       `json:"maximumProcesses"`
}

func LoadConfig(path string) (Config, error) {
	var config Config
	if err := checkPath(path, false, true); err != nil {
		return config, err
	}
	data, err := privatefile.ReadOwned(path, 32<<10)
	if err == nil {
		err = strictjson.Decode(data, &config)
	}
	return config, err
}

// ValidateControlPaths prevents private credentials, runtime inputs or control
// sockets from being projected into the guest workspace.
func (c Config) ValidateControlPaths(paths ...string) error {
	for _, p := range paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || overlap(c.Workspace, p) {
			return errors.New("gvisor: control file overlaps workspace or has an invalid path")
		}
	}
	return nil
}

// checkPath accepts root or service owned components only. Sticky system
// temporary directories may be ancestors of a service-owned private directory.
func checkPath(value string, directory bool, private bool) error {
	if !filepath.IsAbs(value) || value == "/" || filepath.Clean(value) != value {
		return errors.New("gvisor: expected a canonical absolute path")
	}
	for current := value; current != "/"; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		if st.Uid != 0 && st.Uid != uint32(os.Geteuid()) {
			return fmt.Errorf("gvisor: untrusted owner of %s", current)
		}
		if current == value && !directory {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("gvisor: expected regular file %s", current)
			}
		} else if !info.IsDir() {
			return fmt.Errorf("gvisor: expected directory %s", current)
		}
		if info.Mode().Perm()&0022 != 0 && !(current != value && info.IsDir() && info.Mode()&os.ModeSticky != 0 && st.Uid == 0) {
			return fmt.Errorf("gvisor: writable asset or parent %s", current)
		}
		if private && current == value && (st.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0) {
			return errors.New("gvisor: runtime and workspace must be private and service owned")
		}
	}
	return nil
}

func overlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func manifestDigest(commands map[string]string) (string, error) {
	if len(commands) == 0 {
		return "", errors.New("gvisor: empty command manifest")
	}
	values := canonical.Map{}
	for name, exe := range commands {
		values[name] = exe
	}
	return canonical.StructuredDigest("circulusd.gvisor.commands", 1, values)
}

const maximumRuntimeBytes int64 = 512 << 20
const maximumArchiveBytes int64 = 512 << 20
const maximumEntries = 32768

type checkedReader struct {
	ctx context.Context
	r   io.Reader
}

func (r checkedReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Copy or hash an immutable install. A modern runsc package includes released
// executables under gvisor-bin beside runsc; host containerd shims are unused.
func installation(ctx context.Context, runsc, dest string) (string, error) {
	if filepath.Base(runsc) != "runsc" {
		return "", errors.New("gvisor: expected an executable named runsc")
	}
	if err := checkPath(runsc, false, false); err != nil {
		return "", err
	}
	base := filepath.Dir(runsc)
	names := []string{"runsc"}
	helpers := filepath.Join(base, "gvisor-bin")
	entries, err := os.ReadDir(helpers)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if len(entries) > 64 {
		return "", errors.New("gvisor: too many runtime helpers")
	}
	if err == nil {
		if err := checkPath(helpers, true, false); err != nil {
			return "", err
		}
		if dest != "" {
			if err := os.Mkdir(filepath.Join(dest, "gvisor-bin"), 0700); err != nil {
				return "", err
			}
		}
		for _, entry := range entries {
			names = append(names, "gvisor-bin/"+entry.Name())
		}
	}
	sort.Strings(names)
	values := canonical.Map{}
	var total int64
	for _, name := range names {
		file := filepath.Join(base, name)
		if err := checkPath(file, false, false); err != nil {
			return "", err
		}
		in, err := os.Open(file)
		if err != nil {
			return "", err
		}
		info, err := in.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Size() > maximumRuntimeBytes-total {
			in.Close()
			return "", errors.New("gvisor: invalid or oversized runtime executable")
		}
		total += info.Size()
		h := sha256.New()
		var out *os.File
		writer := io.Writer(h)
		if dest != "" {
			out, err = os.OpenFile(filepath.Join(dest, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0500)
			if err != nil {
				in.Close()
				return "", err
			}
			writer = io.MultiWriter(out, h)
		}
		n, err := io.Copy(writer, io.LimitReader(checkedReader{ctx, in}, info.Size()+1))
		err = errors.Join(err, in.Close())
		if out != nil {
			err = errors.Join(err, out.Close())
		}
		if err != nil || n != info.Size() {
			return "", errors.Join(err, errors.New("gvisor: runtime executable changed while reading"))
		}
		values[name] = "sha256:" + hex.EncodeToString(h.Sum(nil))
	}
	return canonical.StructuredDigest("circulusd.gvisor.installation", 1, values)
}

func archive(ctx context.Context, file, dest string) (string, error) {
	if err := checkPath(file, false, false); err != nil {
		return "", err
	}
	in, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maximumArchiveBytes {
		return "", errors.New("gvisor: invalid rootfs tar size")
	}
	h := sha256.New()
	raw := &io.LimitedReader{R: checkedReader{ctx, in}, N: maximumArchiveBytes + 1}
	tee := io.TeeReader(raw, h)
	if dest != "" {
		tr := tar.NewReader(tee)
		seen := map[string]bool{}
		var extracted int64
		for {
			head, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", err
			}
			name := strings.TrimSuffix(head.Name, "/")
			if !filepath.IsLocal(name) || name == "." || path.Clean(name) != name || len(name) > 4096 || len(seen) >= maximumEntries || seen[name] {
				return "", errors.New("gvisor: invalid or duplicate rootfs tar path")
			}
			seen[name] = true
			target := filepath.Join(dest, name)
			if _, err := os.Stat(filepath.Dir(target)); err != nil {
				return "", errors.New("gvisor: rootfs tar must list parent directories first")
			}
			if len(strings.Split(name, "/")) > 128 {
				return "", errors.New("gvisor: rootfs path exceeds depth limit")
			}

			switch head.Typeflag {
			case tar.TypeDir:
				if err := os.Mkdir(target, 0755); err != nil {
					return "", err
				}
			case tar.TypeReg:
				if head.Size < 0 || head.Size > maximumArchiveBytes-extracted {
					return "", errors.New("gvisor: expanded rootfs exceeds size limit")
				}
				extracted += head.Size
				mode := os.FileMode(0444)
				if head.Mode&0111 != 0 {
					mode = 0555
				}
				out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
				if err != nil {
					return "", err
				}
				_, err = io.Copy(out, tr)
				err = errors.Join(err, out.Close())
				if err != nil {
					return "", err
				}
			default:
				return "", errors.New("gvisor: rootfs supports regular files and directories only")
			}
		}
	}
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return "", err
	}
	if raw.N == 0 {
		return "", errors.New("gvisor: rootfs archive exceeded limit")
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// Pins supports offline preparation, hashing the exact same files as launch.
func Pins(ctx context.Context, runsc, rootfs string, commands map[string]string) (runtimeDigest, rootfsDigest, commandDigest string, err error) {
	if runtimeDigest, err = installation(ctx, runsc, ""); err != nil {
		return
	}
	if rootfsDigest, err = archive(ctx, rootfs, ""); err != nil {
		return
	}
	commandDigest, err = manifestDigest(commands)
	return
}
