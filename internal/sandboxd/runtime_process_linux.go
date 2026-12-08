//go:build linux

package sandboxd

import (
	"context"
	"errors"
	"os"
	"syscall"
)

// RuntimeProcess is a trusted host-side runtime with an attached process and a
// protected process handle for interrupting startup before a guest exists.
type RuntimeProcess interface {
	RunningProcess
	KillRuntimeLeader() error
}

// StartRuntimeProcess runs a fixed host runtime or its administrative command.
// It shares the managed child registry with sandboxd's orphan reaper, and asks
// the kernel to kill the attached runtime if its sandboxd parent dies.
func StartRuntimeProcess(ctx context.Context, spec RunSpec) (RuntimeProcess, error) {
	r := developmentExecRunner{sysProcAttr: func(attr *syscall.SysProcAttr) { attr.Pdeathsig = syscall.SIGKILL }}
	p, err := r.Start(ctx, spec)
	if err != nil {
		return nil, err
	}
	return p.(*developmentExecProcess), nil
}

func (p *developmentExecProcess) KillRuntimeLeader() error {
	err := p.command.Process.Kill()
	if errors.Is(err, os.ErrProcessDone) {
		return nil
	}
	return err
}
