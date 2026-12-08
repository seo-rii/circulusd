//go:build unix

package sandboxd

import (
	"context"
	"errors"
	"syscall"
	"testing"
)

type cancelledLaunchContainer struct {
	cancel   context.CancelFunc
	released bool
}

func (container *cancelledLaunchContainer) configure(*syscall.SysProcAttr) { container.cancel() }
func (*cancelledLaunchContainer) kill() error                              { return nil }
func (container *cancelledLaunchContainer) release()                       { container.released = true }

func TestCancelledCgroupSetupCannotStartProcess(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	container := &cancelledLaunchContainer{cancel: cancel}
	runner := developmentExecRunner{newContainer: func() (processContainer, error) { return container, nil }}
	_, err := runner.Start(ctx, RunSpec{ExecutablePath: "/missing-executable", WorkingDirectory: t.TempDir()})
	if !errors.Is(err, context.Canceled) || !container.released {
		t.Fatalf("cancelled launch = %v, container released = %v", err, container.released)
	}
}
