//go:build linux

package sandboxd_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/sandboxd"
)

// A real process that writes more than the replay window before its client
// attaches loses nothing that is inside its output limit.
func TestSupervisorDeliversFastOutputToLateAttach(t *testing.T) {
	t.Parallel()

	for _, executable := range []string{"/bin/sh", "/usr/bin/head"} {
		if _, err := os.Stat(executable); err != nil {
			t.Skipf("development executable unavailable: %v", err)
		}
	}
	supervisor := newShellSupervisor(t, "late-attach-test", sandboxd.NewDevelopmentExecRunner())
	// Three times the 1 MiB replay window, inside an 8 MiB output limit.
	const outputBytes = 3 << 20
	request := shellRequest(t, "late-attach", fmt.Sprintf("/usr/bin/head -c %d /dev/zero", outputBytes))
	request.OutputLimitBytes = 8 << 20
	created, err := supervisor.Spawn(context.Background(), request)
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	attachment, err := supervisor.Attach(context.Background(), created.Handle, 0)
	if err != nil {
		t.Fatalf("Attach(0) 50ms after Spawn error = %v, want the whole output", err)
	}
	defer attachment.Close()
	events, streamErr := collectAttachment(t, attachment)
	if streamErr != nil {
		t.Fatalf("attachment error = %v", streamErr)
	}
	received := 0
	for _, event := range events {
		received += len(event.Data)
	}
	if received != outputBytes || events[len(events)-1].Type != sandboxd.EventExit {
		t.Fatalf("received %d bytes ending with %q, want %d bytes and the exit", received, events[len(events)-1].Type, outputBytes)
	}
	if exit := events[len(events)-1].Result; exit.Reason != sandboxd.ExitReasonExited || exit.ExitCode != 0 {
		t.Fatalf("exit = %#v, want a clean exit", exit)
	}
}
