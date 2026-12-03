//go:build linux

package sandboxd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDevelopmentExecStdinCommitsPartiallyWrittenChunk(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		name := "cancel"
		if deadline {
			name = "deadline"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			stdin := newDevelopmentExecStdin(writer)
			defer stdin.abort()
			capacity := stdinPipeValue(t, writer, false)
			payload := bytes.Repeat([]byte("x"), capacity*2)
			ctx, cancel := context.WithCancel(context.Background())
			if deadline {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
			}
			defer cancel()
			type writeResult struct {
				count int
				err   error
			}
			result := make(chan writeResult, 1)
			go func() {
				count, err := stdin.WriteContext(ctx, payload)
				result <- writeResult{count: count, err: err}
			}()
			// A full pipe proves the write has delivered a prefix. The rest
			// exceeds the pipe capacity and cannot complete without a reader.
			for until := time.Now().Add(3 * time.Second); stdinPipeValue(t, writer, true) < capacity; {
				if time.Now().After(until) {
					t.Fatal("write did not fill the pipe")
				}
				time.Sleep(time.Millisecond)
			}
			if !deadline {
				cancel()
			}
			select {
			case got := <-result:
				// The delivered prefix commits the chunk: it is reported whole
				// and its remainder follows once the reader drains the pipe.
				if got.err != nil || got.count != len(payload) {
					t.Fatalf("WriteContext() = (%d, %v), want the committed chunk (%d, nil)", got.count, got.err, len(payload))
				}
			case <-time.After(3 * time.Second):
				t.Fatal("interrupted pipe write did not return")
			}
			if err := stdin.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}
			delivered, err := io.ReadAll(reader)
			if err != nil || !bytes.Equal(delivered, payload) {
				t.Fatalf("drain after interruption = (%d bytes, %v), want the whole %d-byte chunk and EOF", len(delivered), err, len(payload))
			}
		})
	}
}

func TestDevelopmentExecStdinAbandonsUntouchedChunkAndStaysOpen(t *testing.T) {
	t.Parallel()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	stdin := newDevelopmentExecStdin(writer)
	defer stdin.abort()
	capacity := stdinPipeValue(t, writer, false)
	full := bytes.Repeat([]byte("a"), capacity)
	if count, err := stdin.WriteContext(context.Background(), full); err != nil || count != capacity {
		t.Fatalf("WriteContext(fill) = (%d, %v), want (%d, nil)", count, err, capacity)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if count, err := stdin.WriteContext(ctx, []byte("abandoned")); count != 0 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WriteContext(full pipe) = (%d, %v), want (0, deadline exceeded)", count, err)
	}
	drained := make([]byte, capacity)
	if _, err := io.ReadFull(reader, drained); err != nil {
		t.Fatal(err)
	}
	if count, err := stdin.WriteContext(context.Background(), []byte("next")); err != nil || count != 4 {
		t.Fatalf("WriteContext(after abandoned chunk) = (%d, %v), want (4, nil)", count, err)
	}
	if err := stdin.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	rest, err := io.ReadAll(reader)
	if err != nil || string(rest) != "next" {
		t.Fatalf("remaining input = (%q, %v), want only the chunk written after the abandoned one", rest, err)
	}
}

func TestSupervisorExecStdinSurvivesWriteDeadline(t *testing.T) {
	t.Parallel()
	command, _ := ParseCommandName("shell")
	workingDirectory, _ := ParseWorkspacePath("")
	workspace := t.TempDir()
	supervisor, err := NewSupervisor(Config{
		Authority:         LaunchAuthority{SandboxID: "stdin-deadline", Generation: 1},
		WorkspaceRoot:     workspace,
		Commands:          map[string]string{"shell": "/bin/sh"},
		Runner:            NewDevelopmentExecRunner(),
		ReplayLimitBytes:  1024,
		ReplayLimitEvents: 16,
		SubscriberBuffer:  4,
		ReadChunkBytes:    64,
	})
	if err != nil {
		t.Fatal(err)
	}
	// A stdio server that stops reading for longer than one write deadline.
	created, err := supervisor.Spawn(context.Background(), SpawnRequest{
		RequestID: "request", ProcessID: "process", InvocationID: "invocation",
		Command: command, WorkingDirectory: workingDirectory,
		Arguments: []string{"-c", "while [ ! -e gate ]; do sleep 0.01; done; exec cat > received"},
		StdinMode: StdinStream, OutputLimitBytes: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = supervisor.Signal(context.Background(), created.Handle, SignalKill)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _ = supervisor.Wait(ctx, created.Handle)
	})
	record, err := supervisor.processForHandle(created.Handle)
	if err != nil {
		t.Fatal(err)
	}
	capacity := stdinPipeValue(t, record.stdin.(*developmentExecStdin).pipe, false)
	first := bytes.Repeat([]byte("a"), capacity)
	if err := supervisor.WriteStdin(context.Background(), created.Handle, first); err != nil {
		t.Fatalf("WriteStdin(fill) error = %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := supervisor.WriteStdin(ctx, created.Handle, []byte("not-delivered")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WriteStdin(full pipe) error = %v, want deadline exceeded", err)
	}
	if err := os.WriteFile(workspace+"/gate", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := supervisor.WriteStdin(context.Background(), created.Handle, []byte("resent")); err != nil {
		t.Fatalf("WriteStdin(after deadline) error = %v, want the input to stay open", err)
	}
	if err := supervisor.CloseStdin(context.Background(), created.Handle); err != nil {
		t.Fatalf("CloseStdin() error = %v", err)
	}
	waitContext, cancelWait := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelWait()
	result, err := supervisor.Wait(waitContext, created.Handle)
	if err != nil || result.Reason != ExitReasonExited || result.ExitCode != 0 {
		t.Fatalf("Wait() = (%+v, %v), want a clean exit", result, err)
	}
	received, err := os.ReadFile(workspace + "/received")
	if err != nil {
		t.Fatal(err)
	}
	if want := append(append([]byte(nil), first...), "resent"...); !bytes.Equal(received, want) {
		t.Fatalf("tool received %d bytes, want %d: the filled chunk then the resent one", len(received), len(want))
	}
}

func TestSupervisorExecStdinBoundsQueuedWritesAndClose(t *testing.T) {
	t.Parallel()
	command, _ := ParseCommandName("sleep")
	workingDirectory, _ := ParseWorkspacePath("")
	supervisor, err := NewSupervisor(Config{
		Authority:         LaunchAuthority{SandboxID: "stdin-cancellation", Generation: 1},
		WorkspaceRoot:     t.TempDir(),
		Commands:          map[string]string{"sleep": "/bin/sleep"},
		Runner:            NewDevelopmentExecRunner(),
		ReplayLimitBytes:  1024,
		ReplayLimitEvents: 16,
		SubscriberBuffer:  4,
		ReadChunkBytes:    64,
	})
	if err != nil {
		t.Fatal(err)
	}
	created, err := supervisor.Spawn(context.Background(), SpawnRequest{
		RequestID: "request", ProcessID: "process", InvocationID: "invocation",
		Command: command, WorkingDirectory: workingDirectory, Arguments: []string{"30"},
		StdinMode: StdinStream, OutputLimitBytes: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = supervisor.Signal(context.Background(), created.Handle, SignalKill)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := supervisor.Wait(ctx, created.Handle); err != nil {
			t.Errorf("cleanup Wait() error = %v", err)
		}
	})
	record, err := supervisor.processForHandle(created.Handle)
	if err != nil {
		t.Fatal(err)
	}
	pipe := record.stdin.(*developmentExecStdin).pipe
	capacity := stdinPipeValue(t, pipe, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- supervisor.WriteStdin(ctx, created.Handle, bytes.Repeat([]byte("x"), capacity*2))
	}()
	until := time.Now().Add(3 * time.Second)
	for stdinPipeValue(t, pipe, true) == 0 {
		if time.Now().After(until) {
			t.Fatal("native write did not reach the non-reading process")
		}
		time.Sleep(time.Millisecond)
	}
	queuedContext, cancelQueued := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelQueued()
	queued := make(chan error, 2)
	go func() { queued <- supervisor.WriteStdin(queuedContext, created.Handle, []byte("late")) }()
	go func() { queued <- supervisor.CloseStdin(queuedContext, created.Handle) }()
	for range 2 {
		select {
		case err := <-queued:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("queued stdin operation error = %v, want deadline exceeded", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("queued stdin operation ignored its deadline")
		}
	}
	select {
	case err := <-writeDone:
		t.Fatalf("queued cancellation interrupted the admitted write: %v", err)
	default:
	}
	cancel()
	select {
	case err := <-writeDone:
		// A prefix reached the pipe, so the chunk is committed and the
		// runner delivers its remainder when the process reads.
		if err != nil {
			t.Fatalf("WriteStdin() error = %v, want the partially delivered chunk committed", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("admitted stdin write ignored cancellation")
	}
	// The next chunk waits behind that remainder within its own deadline and
	// leaves the input open when it expires.
	nextContext, cancelNext := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelNext()
	if err := supervisor.WriteStdin(nextContext, created.Handle, []byte("retry")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WriteStdin(behind committed remainder) error = %v, want deadline exceeded", err)
	}
	if err := supervisor.CloseStdin(context.Background(), created.Handle); err != nil {
		t.Fatalf("CloseStdin(after interrupted write) error = %v", err)
	}
}

func stdinPipeValue(t *testing.T, pipe *os.File, pending bool) int {
	t.Helper()
	connection, err := pipe.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var value int
	var syscallErr error
	err = connection.Control(func(fd uintptr) {
		if pending {
			value, syscallErr = unix.IoctlGetInt(int(fd), unix.TIOCINQ)
		} else {
			value, syscallErr = unix.FcntlInt(fd, unix.F_GETPIPE_SZ, 0)
		}
	})
	if err != nil || syscallErr != nil {
		t.Fatalf("inspect pipe: %v", errors.Join(err, syscallErr))
	}
	return value
}
