//go:build linux

package sandboxd

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// maximumProcessCgroupNameAttempts bounds the search for an unused child
	// name when a delegated root already holds stale children.
	maximumProcessCgroupNameAttempts = 1024
	// processCgroupReleaseTimeout bounds how long release waits for killed
	// processes to leave a cgroup before removing it.
	processCgroupReleaseTimeout = 2 * time.Second
	processCgroupPollInterval   = 5 * time.Millisecond
	// maximumNestedProcessCgroups bounds how many cgroups a tool created
	// below its own one release removes per attempt.
	maximumNestedProcessCgroups = 4096
)

// NewCgroupExecRunner returns the os/exec runner with one cgroup v2 child of
// root per process. Each process starts inside its cgroup (CLONE_INTO_CGROUP),
// kill and cancel write cgroup.kill, and Release kills whatever is left and
// removes the cgroup, so no descendant outlives its invocation even after
// setsid. root must be a cgroup v2 directory delegated to the caller, exposing
// cgroup.kill (Linux 5.14 or newer).
//
// The runner fails closed: when root cannot provide this containment it
// returns ErrProcessCgroupUnavailable instead of a process-group runner, and a
// process whose cgroup cannot be created is not started.
func NewCgroupExecRunner(root string) (Runner, error) {
	if root == "" || len(root) > 4096 || !filepath.IsAbs(root) || filepath.Clean(root) != root ||
		root == string(filepath.Separator) || strings.IndexByte(root, 0) >= 0 {
		return nil, fmt.Errorf("%w: process cgroup root must be a canonical absolute path", ErrInvalidConfig)
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %v", ErrProcessCgroupUnavailable, root, err)
	}
	var filesystem unix.Statfs_t
	if err := unix.Fstatfs(fd, &filesystem); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: inspect %s: %v", ErrProcessCgroupUnavailable, root, err)
	}
	if filesystem.Type != unix.CGROUP2_SUPER_MAGIC {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %s is not a cgroup v2 directory", ErrProcessCgroupUnavailable, root)
	}
	var kill unix.Stat_t
	if err := unix.Fstatat(fd, "cgroup.kill", &kill, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
		kill.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %s has no cgroup.kill (Linux 5.14 or newer is required)", ErrProcessCgroupUnavailable, root)
	}
	cgroups := &processCgroupRoot{path: root, fd: fd}
	// Prove delegation now rather than at the first Spawn.
	probe, err := cgroups.create()
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	probe.release()
	if probe.releaseErr != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %s: %v", ErrProcessCgroupUnavailable, root, probe.releaseErr)
	}
	return developmentExecRunner{newContainer: func() (processContainer, error) {
		return cgroups.create()
	}}, nil
}

// processCgroupRoot is the delegated parent of every per-process cgroup. Its
// descriptor stays open for the runner's lifetime.
type processCgroupRoot struct {
	path string
	fd   int
	next atomic.Uint64
}

func (root *processCgroupRoot) create() (*processCgroup, error) {
	for range maximumProcessCgroupNameAttempts {
		name := fmt.Sprintf("process-%016x", root.next.Add(1))
		err := unix.Mkdirat(root.fd, name, 0o755)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%w: create a process cgroup under %s: %v", ErrProcessCgroupUnavailable, root.path, err)
		}
		fd, err := unix.Openat(root.fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			_ = unix.Unlinkat(root.fd, name, unix.AT_REMOVEDIR)
			return nil, fmt.Errorf("%w: open a process cgroup under %s: %v", ErrProcessCgroupUnavailable, root.path, err)
		}
		return &processCgroup{root: root, name: name, fd: fd}, nil
	}
	return nil, fmt.Errorf("%w: no unused process cgroup name under %s", ErrProcessCgroupUnavailable, root.path)
}

// processCgroup is one process's kill domain.
type processCgroup struct {
	root *processCgroupRoot
	name string

	mu         sync.Mutex
	fd         int
	released   bool
	releaseErr error
}

func (group *processCgroup) configure(attributes *syscall.SysProcAttr) {
	attributes.UseCgroupFD = true
	attributes.CgroupFD = group.fd
}

func (group *processCgroup) kill() error {
	group.mu.Lock()
	defer group.mu.Unlock()
	if group.released {
		return nil
	}
	return group.killLocked()
}

func (group *processCgroup) killLocked() error {
	fd, err := unix.Openat(group.fd, "cgroup.kill", unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("sandboxd: open process cgroup.kill: %w", err)
	}
	defer unix.Close(fd)
	if _, err := unix.Write(fd, []byte("1")); err != nil {
		return fmt.Errorf("sandboxd: write process cgroup.kill: %w", err)
	}
	return nil
}

// release kills every remaining member, waits a bounded time for them to
// leave, and removes the cgroup together with any cgroups the tool created
// below it. A cgroup that cannot be removed is left in place; its name is
// never reused.
func (group *processCgroup) release() {
	group.mu.Lock()
	defer group.mu.Unlock()
	if group.released {
		return
	}
	group.released = true
	defer unix.Close(group.fd)
	if err := group.killLocked(); err != nil {
		group.releaseErr = err
		return
	}
	deadline := time.Now().Add(processCgroupReleaseTimeout)
	for {
		err := unix.Unlinkat(group.root.fd, group.name, unix.AT_REMOVEDIR)
		if err == nil {
			return
		}
		if !errors.Is(err, unix.EBUSY) || time.Now().After(deadline) {
			group.releaseErr = fmt.Errorf("sandboxd: remove process cgroup %s: %w", group.name, err)
			return
		}
		if populated, readErr := group.populatedLocked(); readErr == nil && populated {
			_ = group.killLocked()
		} else {
			// cgroup.kill covers the whole subtree, but rmdir is not
			// recursive: a tool sharing sandboxd's UID may have created
			// child cgroups, which must go first.
			removeNestedCgroups(group.fd)
		}
		time.Sleep(processCgroupPollInterval)
	}
}

// removeNestedCgroups removes the cgroups below the directory dirFD, deepest
// first. A child that is still populated stays for the next attempt.
func removeNestedCgroups(dirFD int) {
	var found []string // pre-order: every cgroup after its parent
	pending := []string{"."}
	for len(pending) > 0 && len(found) < maximumNestedProcessCgroups {
		directory := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		for _, name := range childCgroupNames(dirFD, directory) {
			child := name
			if directory != "." {
				child = directory + "/" + name
			}
			found = append(found, child)
			pending = append(pending, child)
		}
	}
	for index := len(found) - 1; index >= 0; index-- {
		_ = unix.Unlinkat(dirFD, found[index], unix.AT_REMOVEDIR)
	}
}

func childCgroupNames(dirFD int, directory string) []string {
	fd, err := unix.Openat(dirFD, directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil
	}
	listing := os.NewFile(uintptr(fd), directory)
	defer listing.Close()
	entries, err := listing.ReadDir(-1)
	if err != nil {
		return nil
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	return names
}

func (group *processCgroup) populatedLocked() (bool, error) {
	fd, err := unix.Openat(group.fd, "cgroup.events", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	var buffer [256]byte
	count, err := unix.Read(fd, buffer[:])
	if err != nil {
		return false, err
	}
	for _, line := range bytes.Split(buffer[:count], []byte("\n")) {
		if value, found := bytes.CutPrefix(line, []byte("populated ")); found {
			return string(value) != "0", nil
		}
	}
	return false, errors.New("sandboxd: cgroup.events has no populated key")
}
