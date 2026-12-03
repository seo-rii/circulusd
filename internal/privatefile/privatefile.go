//go:build unix

// Package privatefile opens the private input and output files of the
// qualification and observation commands. It follows no symbolic link in the
// final path component and checks ownership and permissions on the opened
// descriptor, so a path swapped after the check cannot be used instead.
package privatefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

var (
	// ErrNotPrivate reports a file or directory that is not a regular file
	// or directory owned by the effective user without group or other
	// permissions, or a file with more than one hard link.
	ErrNotPrivate = errors.New("private file: not a private file owned by this user")
	// ErrTooLarge reports an input larger than the caller's bound.
	ErrTooLarge = errors.New("private file: input exceeds its bound")
	// ErrRelativePath reports a path that is not absolute.
	ErrRelativePath = errors.New("private file: path must be absolute")
)

// Create creates a new file at the absolute path with mode 0600. The file must
// not exist (a symbolic link counts as existing), and its parent directory must
// be owned by the effective user and have no group or other permissions. The
// path is used as given: Create neither cleans nor resolves it. name is the
// name of the returned *os.File.
func Create(path, name string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, ErrRelativePath
	}
	parent, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	var status unix.Stat_t
	if unix.Fstat(parent, &status) != nil || status.Uid != uint32(os.Geteuid()) || status.Mode&0o077 != 0 {
		return nil, ErrNotPrivate
	}
	descriptor, err := unix.Openat(parent, filepath.Base(path), unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(descriptor), name), nil
}

// ReadOwned reads a regular file of at most maximum bytes that is owned by the
// effective user, has no group or other permissions and exactly one hard link.
// A relative path is resolved against the working directory.
func ReadOwned(path string, maximum int64) ([]byte, error) {
	descriptor, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(descriptor), "private-input")
	defer file.Close()
	var status unix.Stat_t
	if unix.Fstat(descriptor, &status) != nil || status.Mode&unix.S_IFMT != unix.S_IFREG ||
		status.Uid != uint32(os.Geteuid()) || status.Mode&0o077 != 0 || status.Nlink != 1 {
		return nil, ErrNotPrivate
	}
	if status.Size > maximum {
		return nil, ErrTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maximum {
		return nil, ErrTooLarge
	}
	return data, nil
}
