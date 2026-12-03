//go:build linux

package agent

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOSWorkerdProcessWaitReturnsWhenTheLeaderExitsWhileADescendantHoldsOutput(t *testing.T) {
	output := &boundedWorkerdWriter{limit: 1024}
	started, err := (osWorkerdProcessStarter{}).Start(workerdLaunchCommand{
		Executable: "/bin/sh",
		// The background child inherits stdout and stderr and outlives the
		// leader, as a helper process of workerd could.
		Arguments:       []string{"-c", "sleep 30 & echo leader-exiting; exit 0"},
		CgroupFD:        -1,
		Stdout:          output,
		Stderr:          output,
		AgentInstanceID: workerdTestAgentInstanceID(0),
		ShardID:         "wait-leader-exit",
		ShardGeneration: 1,
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() { _ = unix.Kill(-started.PID(), unix.SIGKILL) })
	waited := make(chan error, 1)
	go func() { waited <- started.Wait() }()
	select {
	case <-waited:
	case <-time.After(10 * time.Second):
		t.Fatal("Wait() did not return after the leader exited; a descendant holding the output pipe hid the exit")
	}
}
