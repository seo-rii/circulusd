package sandboxd

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAttachmentWatcherPreservesBackpressureResult(t *testing.T) {
	for _, liveWatcher := range []bool{false, true} {
		name := "completion-before-watcher"
		if liveWatcher {
			name = "cancellable-attachment"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			runner := NewFakeRunner()
			supervisor, err := NewSupervisor(Config{
				Authority:     LaunchAuthority{SandboxID: "attachment-watch", Generation: 1},
				WorkspaceRoot: "/workspace", Commands: map[string]string{"tool": "/bin/tool"},
				Runner: runner, ReplayLimitBytes: 1024, ReplayLimitEvents: 16,
				SubscriberBuffer: 1, ReadChunkBytes: 1,
			})
			if err != nil {
				t.Fatal(err)
			}
			command, _ := ParseCommandName("tool")
			workingDirectory, _ := ParseWorkspacePath("")
			created, err := supervisor.Spawn(context.Background(), SpawnRequest{
				RequestID: "request", ProcessID: "process", InvocationID: "invocation",
				Command: command, WorkingDirectory: workingDirectory,
				StdinMode: StdinClosed, OutputLimitBytes: 1024,
			})
			if err != nil {
				t.Fatal(err)
			}
			process := <-runner.Started()
			defer process.Complete(RunResult{ExitCode: 0})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			attachmentContext := context.Background()
			if liveWatcher {
				attachmentContext = ctx
			}
			attachment, err := supervisor.Attach(attachmentContext, created.Handle, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer attachment.Close()
			record, err := supervisor.processForHandle(created.Handle)
			if err != nil {
				t.Fatal(err)
			}
			record.mu.Lock()
			subscriber := record.subscribers[record.nextSubscriberID]
			record.mu.Unlock()
			emitted := make(chan struct{})
			go func() {
				defer close(emitted)
				for _, value := range []byte("abcdef") {
					if process.EmitStdout([]byte{value}) != nil {
						return
					}
				}
			}()
			// The unread attachment pauses the producer. Canceling the process
			// bounds its output drain, after which the lagging attachment is
			// disconnected with an explicit backpressure error.
			waitForSupervisorCondition(t, func() bool { return record.outputPaused.Load() > 0 })
			if err := supervisor.Signal(context.Background(), created.Handle, SignalCancel); err != nil {
				t.Fatal(err)
			}
			waitForSupervisorCondition(t, func() bool {
				record.mu.Lock()
				defer record.mu.Unlock()
				return subscriber.finished
			})
			<-emitted
			for range attachment.Events {
			}
			// Completion retains the queued-replay capacity until its owner
			// closes or cancels the attachment, including after backpressure.
			if liveWatcher {
				cancel()
			} else {
				attachment.Close()
			}
			// Run the actual watcher body to completion before reading Done.
			// This deterministically detects a watcher stealing the public error
			// without relying on a sleep or racing the caller against it.
			watcherDone := make(chan struct{})
			go func() {
				supervisor.watchAttachment(ctx, record, subscriber)
				close(watcherDone)
			}()
			select {
			case <-watcherDone:
			case <-time.After(3 * time.Second):
				t.Fatal("watcher did not observe attachment completion")
			}
			if err := <-attachment.Done; !errors.Is(err, ErrOutputBackpressure) {
				t.Fatalf("attachment result = %v, want output backpressure", err)
			}
			if _, open := <-attachment.Done; open {
				t.Fatal("attachment result channel did not close after its one error")
			}
		})
	}
}

func waitForSupervisorCondition(t *testing.T, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !condition(); {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for supervisor condition")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
