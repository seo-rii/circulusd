//go:build linux

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/sandboxd"
)

// A script that answers its input as it reads writes while stdin is still
// being delivered. The event stream must already be attached by then: the
// supervisor keeps only a bounded window of events for an absent client, and
// here the script writes more events than that window holds.
func TestHarnessAttachesBeforeFeedingStdin(t *testing.T) {
	fixture := newHarnessTransport(t)
	client := fixture.client(t)
	if err := client.handshake(context.Background()); err != nil {
		t.Fatal(err)
	}
	executor := newExecutor(client, fixture.inst, "nsjail", fixture.environment)
	// The largest stdin a run may carry: sixteen protocol chunks.
	stdin := strings.Repeat("0123456789abcde\n", maximumStdinBytes/16)
	type outcome struct {
		result *runResult
		err    error
	}
	finished := make(chan outcome, 1)
	go func() {
		result, err := executor.run(context.Background(), runRequest{SessionID: "session-stdin-order", TurnID: "turn-stdin-order", ToolCallID: "call-stdin-order", Code: "pass", Stdin: stdin, ReplayPolicy: "never", TimeoutMs: 20000})
		finished <- outcome{result, err}
	}()
	var process *sandboxd.FakeProcess
	select {
	case process = <-fixture.runner.Started():
	case <-time.After(5 * time.Second):
		t.Fatal("harness spawn did not reach the supervisor")
	}
	defer process.Complete(sandboxd.RunResult{})
	deadline := time.Now().Add(5 * time.Second)
	for len(process.StdinBytes()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no stdin reached the process")
		}
		time.Sleep(time.Millisecond)
	}
	// More separate writes than the fixture's 128-event replay window.
	const answers = 400
	for range answers {
		if err := process.EmitStdout([]byte("ok\n")); err != nil {
			t.Fatal(err)
		}
	}
	process.Complete(sandboxd.RunResult{ExitCode: 0})
	select {
	case got := <-finished:
		if got.err != nil {
			t.Fatalf("run error = %v, want every answer collected", got.err)
		}
		if want := strings.Repeat("ok\n", answers); got.result.Stdout != want || got.result.ExitCode != 0 {
			t.Fatalf("stdout has %d bytes (exit %d), want %d bytes", len(got.result.Stdout), got.result.ExitCode, len(want))
		}
	case <-time.After(20 * time.Second):
		t.Fatal("harness did not finish the run")
	}
}
