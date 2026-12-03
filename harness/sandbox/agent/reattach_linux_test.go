//go:build linux

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/sandboxd"
)

func exhausted(reason string) error {
	err := connect.NewError(connect.CodeResourceExhausted, errors.New("sandbox resource bound was exceeded"))
	if reason != "" {
		detail, detailErr := connect.NewErrorDetail(&v1.PublicError{Code: v1.ErrorCode_ERROR_CODE_RESOURCE_EXHAUSTED, Reason: reason})
		if detailErr != nil {
			panic(detailErr)
		}
		err.AddDetail(detail)
	}
	return err
}

// Only a full idempotency ledger is cured by a fresh sandbox generation; the
// other resource_exhausted causes must not cost the session its workspace.
func TestOnlyLedgerExhaustionRelaunchesTheSandbox(t *testing.T) {
	for _, test := range []struct {
		name               string
		err                error
		relaunch, reattach bool
	}{
		{"ledger full", exhausted("IDEMPOTENCY_LEDGER_FULL"), true, false},
		{"output backpressure", exhausted("PROCESS_OUTPUT_BACKPRESSURE"), false, true},
		{"attachment capacity", exhausted("PROCESS_ATTACHMENT_CAPACITY"), false, true},
		{"message too large", exhausted(""), false, false},
		{"sandboxd gone", connect.NewError(connect.CodeUnavailable, errors.New("EOF")), true, false},
		{"no answer", connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded), true, false},
		{"permit rejected", connect.NewError(connect.CodeFailedPrecondition, errors.New("rejected")), false, false},
	} {
		wrapped := &spawnedError{err: test.err}
		if got := shouldRelaunch(wrapped); got != test.relaunch {
			t.Errorf("%s: shouldRelaunch = %t, want %t", test.name, got, test.relaunch)
		}
		if got := canReattach(test.err); got != test.reattach {
			t.Errorf("%s: canReattach = %t, want %t", test.name, got, test.reattach)
		}
	}
}

// A run whose attachment sandboxd refuses for capacity keeps its process and
// attaches again from its last sequence once capacity is back.
func TestHarnessReattachesAfterRecoverableStreamRefusal(t *testing.T) {
	fixture := newHarnessTransport(t, func(config *sandboxd.Config) { config.MaximumAttachments = 1 })
	client := fixture.client(t)
	if err := client.handshake(context.Background()); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		result *runResult
		err    error
	}
	start := func(session string) (<-chan outcome, *sandboxd.FakeProcess) {
		finished := make(chan outcome, 1)
		executor := newExecutor(client, fixture.inst, "nsjail", fixture.environment)
		go func() {
			result, err := executor.run(context.Background(), runRequest{SessionID: session, TurnID: "turn-" + session, ToolCallID: "call-" + session, Code: "pass", ReplayPolicy: "never", TimeoutMs: 20000})
			finished <- outcome{result, err}
		}()
		select {
		case process := <-fixture.runner.Started():
			return finished, process
		case <-time.After(5 * time.Second):
			t.Fatal("harness spawn did not reach the supervisor")
			return nil, nil
		}
	}
	holderDone, holder := start("holder")
	defer holder.Complete(sandboxd.RunResult{})
	// Let the first run take the only attachment.
	time.Sleep(300 * time.Millisecond)
	waitingDone, waiting := start("waiting")
	defer waiting.Complete(sandboxd.RunResult{})
	// The second run is refused for capacity; it must keep trying, not cancel.
	select {
	case got := <-waitingDone:
		t.Fatalf("run ended while attachment capacity was exhausted: result=%+v error=%v", got.result, got.err)
	case <-time.After(500 * time.Millisecond):
	}
	if signals := waiting.Signals(); len(signals) != 0 {
		t.Fatalf("process was signalled %v while its run waited for attachment capacity", signals)
	}
	holder.Complete(sandboxd.RunResult{ExitCode: 0})
	select {
	case got := <-holderDone:
		if got.err != nil {
			t.Fatalf("first run error = %v", got.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first run did not finish")
	}
	if err := waiting.EmitStdout([]byte("late but complete\n")); err != nil {
		t.Fatal(err)
	}
	waiting.Complete(sandboxd.RunResult{ExitCode: 0})
	select {
	case got := <-waitingDone:
		if got.err != nil || got.result.Stdout != "late but complete\n" || got.result.ExitCode != 0 {
			t.Fatalf("second run result=%+v error=%v, want its output after re-attaching", got.result, got.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("second run did not finish after capacity came back")
	}
}
