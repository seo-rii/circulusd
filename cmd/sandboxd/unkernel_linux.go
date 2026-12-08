//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"

	"github.com/hancomac/circulusd/internal/sandboxd"
	"github.com/hancomac/circulusd/internal/workspace/materialized"
	"golang.org/x/sys/unix"
)

const unkernelToolUID = 1000

// Each SDK pipe connection is opened by the trusted Node supervisor. Both
// ends of this relay are inside the guest; sandboxd independently checks
// SO_PEERCRED and the one-use boot nonce on its private Unix socket.
func relayUnkernelControl() error {
	if os.Geteuid() != 0 {
		return os.ErrPermission
	}
	socket, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: defaultControlSocketPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer socket.Close()
	go func() {
		if _, err := io.Copy(socket, os.Stdin); err != nil {
			socket.Close()
			return
		}
		socket.CloseWrite()
	}()
	_, err = io.Copy(os.Stdout, socket)
	return err
}

type unkernelToolRunner struct{ sandboxd.Runner }

func (runner unkernelToolRunner) ProcessContainment() sandboxd.ProcessContainment {
	if reporter, ok := runner.Runner.(interface {
		ProcessContainment() sandboxd.ProcessContainment
	}); ok {
		return reporter.ProcessContainment()
	}
	return ""
}

func (runner unkernelToolRunner) Start(ctx context.Context, spec sandboxd.RunSpec) (sandboxd.RunningProcess, error) {
	spec.Arguments = append([]string{"--unkernel-tool", spec.ExecutablePath}, spec.Arguments...)
	spec.ExecutablePath = "/proc/self/exe"
	return runner.Runner.Start(ctx, spec)
}

// Drop the guest supervisor's identity before running even the first
// instruction in a registry command. NO_NEW_PRIVS also covers subsequent
// execs of setuid or file-capability binaries in the distribution image.
func execUnkernelTool(argv []string) error {
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return errors.New("expected an absolute command")
	}
	runtime.LockOSThread()
	// main exits on error, so the privileged OS thread is never reused.
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if err := unix.Setgroups(nil); err != nil {
		return err
	}
	if err := unix.Setresgid(unkernelToolUID, unkernelToolUID, unkernelToolUID); err != nil {
		return err
	}
	if err := unix.Setresuid(unkernelToolUID, unkernelToolUID, unkernelToolUID); err != nil {
		return err
	}
	return unix.Exec(argv[0], argv, os.Environ())
}

func transferUnkernelWorkspace(operation string) error {
	if os.Geteuid() != 0 {
		return os.ErrPermission
	}
	limits := materialized.Limits{MaxEntries: 16384, MaxFileBytes: 64 << 20, MaxTotalBytes: 64 << 20}
	switch operation {
	case "--unkernel-import":
		_, err := materialized.ImportArchiveAs(context.Background(), "/run/circulusd/projection/tree", os.Stdin, limits, materialized.Ownership{UID: unkernelToolUID, GID: unkernelToolUID})
		return err
	case "--unkernel-export":
		_, err := materialized.ExportArchive(context.Background(), "/workspace", os.Stdout, limits)
		return err
	default:
		return errors.New("unknown transfer operation")
	}
}
