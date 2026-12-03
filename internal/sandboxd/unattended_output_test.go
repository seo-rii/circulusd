package sandboxd_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/sandboxd"
)

// emitLetters writes count one-byte outputs. Each write returns only once the
// supervisor has read it, so a paused process leaves the writer blocked.
func emitLetters(process *sandboxd.FakeProcess, count int) (string, <-chan error) {
	var expected strings.Builder
	for index := range count {
		expected.WriteByte(byte('a' + index%26))
	}
	emitted := make(chan error, 1)
	go func() {
		for _, letter := range []byte(expected.String()) {
			if err := process.EmitStdout([]byte{letter}); err != nil {
				emitted <- err
				return
			}
		}
		emitted <- nil
	}()
	return expected.String(), emitted
}

func readStdout(t *testing.T, attachment *sandboxd.Attachment, want int) (string, uint64) {
	t.Helper()
	var stdout strings.Builder
	var last uint64
	deadline := time.After(10 * time.Second)
	for stdout.Len() < want {
		select {
		case event, open := <-attachment.Events:
			if !open {
				t.Fatalf("attachment ended after %q (error %v), want %d bytes", stdout.String(), <-attachment.Done, want)
			}
			if last != 0 && event.Sequence != last+1 {
				t.Fatalf("event sequence %d follows %d: output was lost", event.Sequence, last)
			}
			last = event.Sequence
			if event.Type == sandboxd.EventStdout {
				stdout.Write(event.Data)
			}
		case <-deadline:
			t.Fatalf("timed out after %q, want %d bytes", stdout.String(), want)
		}
	}
	return stdout.String(), last
}

// Output a process writes before its client attaches is kept: once the replay
// window is full the process pauses instead of dropping the oldest events.
func TestSupervisorKeepsOutputUntilFirstAttach(t *testing.T) {
	t.Parallel()

	supervisor, runner := newFakeSupervisor(t, sandboxd.Config{
		ReplayLimitBytes:  4096,
		ReplayLimitEvents: 8,
		SubscriberBuffer:  4,
		ReadChunkBytes:    1,
	})
	created, err := supervisor.Spawn(context.Background(), validSpawnRequest(t))
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	process := nextFakeProcess(t, runner)
	expected, emitted := emitLetters(process, 40)
	select {
	case err := <-emitted:
		t.Fatalf("40 events passed an 8-event replay window with no client attached (error %v); output was dropped", err)
	case <-time.After(200 * time.Millisecond):
	}

	attachment, err := supervisor.Attach(context.Background(), created.Handle, 0)
	if err != nil {
		t.Fatalf("Attach(0) after unattended output error = %v, want every event retained", err)
	}
	defer attachment.Close()
	stdout, _ := readStdout(t, attachment, len(expected))
	if stdout != expected {
		t.Fatalf("stdout = %q, want %q", stdout, expected)
	}
	if err := <-emitted; err != nil {
		t.Fatalf("EmitStdout() error = %v", err)
	}
	process.Complete(sandboxd.RunResult{ExitCode: 0})
	tail, streamErr := collectAttachment(t, attachment)
	if streamErr != nil || len(tail) == 0 || tail[len(tail)-1].Type != sandboxd.EventExit {
		t.Fatalf("attachment tail = %#v, error %v, want the exit event", tail, streamErr)
	}
}

// A client between two attachments finds everything after its last sequence,
// including events that were queued for it but unread when it disconnected.
func TestSupervisorKeepsOutputAcrossReattach(t *testing.T) {
	t.Parallel()

	supervisor, runner := newFakeSupervisor(t, sandboxd.Config{
		ReplayLimitBytes:  4096,
		ReplayLimitEvents: 8,
		SubscriberBuffer:  4,
		ReadChunkBytes:    1,
	})
	created, err := supervisor.Spawn(context.Background(), validSpawnRequest(t))
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	process := nextFakeProcess(t, runner)
	first, err := supervisor.Attach(context.Background(), created.Handle, 0)
	if err != nil {
		t.Fatalf("Attach() error = %v", err)
	}
	expected, emitted := emitLetters(process, 40)
	head, last := readStdout(t, first, 2)
	// Let the supervisor queue more for this attachment, then drop it unread.
	time.Sleep(100 * time.Millisecond)
	first.Close()
	select {
	case err := <-emitted:
		t.Fatalf("output ran on with no client attached (error %v); events after sequence %d were dropped", err, last)
	case <-time.After(200 * time.Millisecond):
	}

	second, err := supervisor.Attach(context.Background(), created.Handle, last)
	if err != nil {
		t.Fatalf("Attach(%d) error = %v, want a resumable stream", last, err)
	}
	defer second.Close()
	rest, _ := readStdout(t, second, len(expected)-len(head))
	if head+rest != expected {
		t.Fatalf("stdout = %q, want %q", head+rest, expected)
	}
	if err := <-emitted; err != nil {
		t.Fatalf("EmitStdout() error = %v", err)
	}
	process.Complete(sandboxd.RunResult{ExitCode: 0})
}

// The unattended pause is bounded: a process whose client never attaches runs
// on after the grace, and the replay window then keeps only the newest events.
func TestSupervisorUnattendedOutputPauseIsBounded(t *testing.T) {
	t.Parallel()

	const grace = 300 * time.Millisecond
	supervisor, runner := newFakeSupervisor(t, sandboxd.Config{
		ReplayLimitBytes:      4096,
		ReplayLimitEvents:     8,
		SubscriberBuffer:      4,
		ReadChunkBytes:        1,
		UnattendedOutputGrace: grace,
	})
	created, err := supervisor.Spawn(context.Background(), validSpawnRequest(t))
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	process := nextFakeProcess(t, runner)
	started := time.Now()
	_, emitted := emitLetters(process, 40)
	select {
	case err := <-emitted:
		if err != nil {
			t.Fatalf("EmitStdout() error = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("process stayed paused beyond the unattended output grace")
	}
	if elapsed := time.Since(started); elapsed < grace/2 {
		t.Fatalf("output finished after %v, want it held for most of the %v grace", elapsed, grace)
	}
	if _, err := supervisor.Attach(context.Background(), created.Handle, 0); !errors.Is(err, sandboxd.ErrReplayUnavailable) {
		t.Fatalf("Attach(0) after the grace error = %v, want ErrReplayUnavailable", err)
	}
	process.Complete(sandboxd.RunResult{ExitCode: 0})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if result, err := supervisor.Wait(ctx, created.Handle); err != nil || result.Reason != sandboxd.ExitReasonExited {
		t.Fatalf("Wait() = %#v, %v, want a clean exit", result, err)
	}
}

// A deadline still ends a process that is paused for an absent client.
func TestSupervisorDeadlineEndsUnattendedOutputPause(t *testing.T) {
	t.Parallel()

	supervisor, runner := newFakeSupervisor(t, sandboxd.Config{
		ReplayLimitBytes:  4096,
		ReplayLimitEvents: 8,
		SubscriberBuffer:  4,
		ReadChunkBytes:    1,
	})
	request := validSpawnRequest(t)
	request.Deadline = time.Now().Add(300 * time.Millisecond)
	created, err := supervisor.Spawn(context.Background(), request)
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	process := nextFakeProcess(t, runner)
	_, emitted := emitLetters(process, 40)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	result, err := supervisor.Wait(ctx, created.Handle)
	if err != nil {
		t.Fatalf("Wait() error = %v, want the deadline to end the paused process", err)
	}
	if result.Reason != sandboxd.ExitReasonDeadline {
		t.Fatalf("Wait() = %#v, want a deadline result", result)
	}
	<-emitted
}
