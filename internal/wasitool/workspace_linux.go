//go:build linux

package wasitool

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/hancomac/circulusd/internal/sandboxd"
	"golang.org/x/sys/unix"
)

func validFile(name string) bool {
	_, err := sandboxd.ParseWorkspacePath(name)
	return err == nil
}

func openWorkspace(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("expected canonical workspace path")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func below(root *os.File, name string, flags uint64) (*os.File, error) {
	fd, err := unix.Openat2(int(root.Fd()), name, &unix.OpenHow{Flags: flags | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func workspaceInput(ctx context.Context, root *os.File, name string) ([]byte, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	f, err := below(root, name, unix.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size > maxIO {
		return nil, errors.New("invalid WASI workspace input")
	}
	return readInput(ctx, f)
}

func readInput(ctx context.Context, r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(cancelableReader{ctx, r}, maxIO+1))
	if len(data) > maxIO {
		return nil, errors.New("WASI input limit exceeded")
	}
	return data, err
}

func publish(ctx context.Context, dir *os.File, basename string, data io.Reader) error {
	// The reviewed parent remains pinned across execution. Rename replaces only
	// this single directory entry; it never follows an existing target symlink.
	if err := context.Cause(ctx); err != nil {
		return err
	}
	temp := ".circulusd-wasi-" + rand.Text()
	fd, err := unix.Openat(int(dir.Fd()), temp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(int(dir.Fd()), temp, 0)
	f := os.NewFile(uintptr(fd), temp)
	_, err = io.Copy(f, cancelableReader{ctx, data})
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return unix.Renameat(int(dir.Fd()), temp, int(dir.Fd()), basename)
}
