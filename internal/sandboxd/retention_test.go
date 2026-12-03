package sandboxd

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type retentionClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *retentionClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *retentionClock) Advance(delta time.Duration) {
	clock.mu.Lock()
	clock.now = clock.now.Add(delta)
	clock.mu.Unlock()
}

func newRetentionSupervisor(t *testing.T, configure func(*Config)) (*Supervisor, *FakeRunner) {
	t.Helper()
	runner := NewFakeRunner()
	config := Config{
		Authority:     LaunchAuthority{SandboxID: "retention", Generation: 1},
		WorkspaceRoot: "/workspace", Commands: map[string]string{"tool": "/bin/tool"},
		Runner: runner, ReplayLimitBytes: 1 << 20, ReplayLimitEvents: 128,
		SubscriberBuffer: 4, ReadChunkBytes: 4096,
	}
	if configure != nil {
		configure(&config)
	}
	supervisor, err := NewSupervisor(config)
	if err != nil {
		t.Fatal(err)
	}
	return supervisor, runner
}

func retentionSpawnRequest(index int) SpawnRequest {
	command, _ := ParseCommandName("tool")
	workingDirectory, _ := ParseWorkspacePath("")
	return SpawnRequest{
		RequestID: fmt.Sprintf("request-%d", index), ProcessID: fmt.Sprintf("process-%d", index),
		InvocationID: fmt.Sprintf("invocation-%d", index),
		Command:      command, WorkingDirectory: workingDirectory,
		StdinMode: StdinClosed, OutputLimitBytes: 1 << 20,
	}
}

// runToCompletion spawns one process that writes output and exits, and waits
// for its terminal result.
func runToCompletion(t *testing.T, supervisor *Supervisor, runner *FakeRunner, index int) ProcessHandle {
	t.Helper()
	created, err := supervisor.Spawn(context.Background(), retentionSpawnRequest(index))
	if err != nil {
		t.Fatalf("Spawn(%d) error = %v", index, err)
	}
	process := <-runner.Started()
	if err := process.EmitStdout([]byte("output that the replay buffer retains")); err != nil {
		t.Fatal(err)
	}
	process.Complete(RunResult{ExitCode: 0})
	if _, err := supervisor.Wait(context.Background(), created.Handle); err != nil {
		t.Fatalf("Wait(%d) error = %v", index, err)
	}
	return created.Handle
}

func (supervisor *Supervisor) retainedCounts() (processes, requests, processIDs int) {
	supervisor.mu.Lock()
	defer supervisor.mu.Unlock()
	return len(supervisor.processes), len(supervisor.requests), len(supervisor.processIDs)
}

func TestSupervisorBoundsFinishedProcessRecords(t *testing.T) {
	t.Parallel()
	supervisor, runner := newRetentionSupervisor(t, nil)
	const runs = 1000
	var handles []ProcessHandle
	for index := range runs {
		handles = append(handles, runToCompletion(t, supervisor, runner, index))
	}
	// The default count bound holds even while every record is inside the
	// time-based retention window.
	const bound = 256
	processes, requests, processIDs := supervisor.retainedCounts()
	if processes > bound || requests > bound || processIDs > bound {
		t.Fatalf("after %d finished processes the supervisor retains %d records, %d request IDs and %d process IDs, want at most %d",
			runs, processes, requests, processIDs, bound)
	}
	// The newest results remain readable; the oldest have been evicted.
	if _, err := supervisor.Wait(context.Background(), handles[runs-1]); err != nil {
		t.Fatalf("Wait(newest) error = %v", err)
	}
	if _, err := supervisor.Wait(context.Background(), handles[0]); !errors.Is(err, ErrProcessExpired) || !errors.Is(err, ErrUnknownProcess) {
		t.Fatalf("Wait(oldest) error = %v, want an expired, unknown process", err)
	}
}

func TestSupervisorEvictsFinishedProcessAfterRetention(t *testing.T) {
	t.Parallel()
	clock := &retentionClock{now: time.Unix(1_800_000_000, 0)}
	supervisor, runner := newRetentionSupervisor(t, func(config *Config) {
		config.Clock = clock.Now
		config.TerminalRetention = time.Minute
	})

	// A running process is never evicted, however long it runs.
	running, err := supervisor.Spawn(context.Background(), retentionSpawnRequest(0))
	if err != nil {
		t.Fatal(err)
	}
	runningProcess := <-runner.Started()
	defer runningProcess.Complete(RunResult{ExitCode: 0})

	finished := runToCompletion(t, supervisor, runner, 1)
	result, err := supervisor.Wait(context.Background(), finished)
	if err != nil || !result.FinishedAt.Equal(clock.Now()) {
		t.Fatalf("Wait() = (%+v, %v), want a result stamped by the supervisor clock", result, err)
	}
	clock.Advance(time.Minute - time.Millisecond)
	// Inside retention the record answers Wait, Attach, and same-request Spawn.
	reused, err := supervisor.Spawn(context.Background(), retentionSpawnRequest(1))
	if err != nil || !reused.Reused || reused.Handle != finished {
		t.Fatalf("Spawn(retry) = (%+v, %v), want the retained handle", reused, err)
	}
	attachment, err := supervisor.Attach(context.Background(), finished, 0)
	if err != nil {
		t.Fatalf("Attach() inside retention error = %v", err)
	}
	attachment.Close()
	if runner.StartCount() != 2 {
		t.Fatalf("runner starts = %d, want 2", runner.StartCount())
	}

	clock.Advance(time.Millisecond)
	if !supervisor.Expired(finished) {
		t.Fatal("supervisor retains a finished process after its retention")
	}
	if _, err := supervisor.Wait(context.Background(), finished); !errors.Is(err, ErrProcessExpired) {
		t.Fatalf("Wait() after retention error = %v, want ErrProcessExpired", err)
	}
	if _, err := supervisor.Attach(context.Background(), finished, 0); !errors.Is(err, ErrProcessExpired) {
		t.Fatalf("Attach() after retention error = %v, want ErrProcessExpired", err)
	}
	if processes, requests, processIDs := supervisor.retainedCounts(); processes != 1 || requests != 1 || processIDs != 1 {
		t.Fatalf("retained (records, requests, process IDs) = (%d, %d, %d), want only the running process", processes, requests, processIDs)
	}
	if supervisor.Expired(running.Handle) {
		t.Fatal("supervisor evicted a running process")
	}
	waitContext, cancelWait := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancelWait()
	if _, err := supervisor.Wait(waitContext, running.Handle); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait() on the running process error = %v, want it still running", err)
	}
	// A handle that was never issued stays distinct from an expired one.
	forged := finished
	forged.recordID = 1 << 40
	if _, err := supervisor.Wait(context.Background(), forged); !errors.Is(err, ErrUnknownProcess) || errors.Is(err, ErrProcessExpired) {
		t.Fatalf("Wait(unissued) error = %v, want only ErrUnknownProcess", err)
	}
}

func (supervisor *Supervisor) retainedReplayBytes() int {
	supervisor.mu.Lock()
	records := make([]*processRecord, 0, len(supervisor.processes))
	for _, record := range supervisor.processes {
		records = append(records, record)
	}
	supervisor.mu.Unlock()
	total := 0
	for _, record := range records {
		record.mu.Lock()
		total += record.replayBytes
		record.mu.Unlock()
	}
	return total
}

// Finished records keep their replay buffers inside the sandbox's own memory
// limit, so their total size is bounded, not only their number (review
// 2026-12-02, X-10).
func TestSupervisorBoundsFinishedReplayBytes(t *testing.T) {
	t.Parallel()
	// Read the output in 64 KiB chunks: eight events per process fit the
	// 128-event replay window, so a process writing with no client attached
	// finishes instead of pausing until a client attaches.
	supervisor, runner := newRetentionSupervisor(t, func(config *Config) {
		config.ReadChunkBytes = 64 << 10
	})
	const runs = 64
	output := make([]byte, 512<<10)
	var handles []ProcessHandle
	for index := range runs {
		created, err := supervisor.Spawn(context.Background(), retentionSpawnRequest(index))
		if err != nil {
			t.Fatalf("Spawn(%d) error = %v", index, err)
		}
		process := <-runner.Started()
		if err := process.EmitStdout(output); err != nil {
			t.Fatal(err)
		}
		process.Complete(RunResult{ExitCode: 0})
		if _, err := supervisor.Wait(context.Background(), created.Handle); err != nil {
			t.Fatalf("Wait(%d) error = %v", index, err)
		}
		handles = append(handles, created.Handle)
	}
	if retained := supervisor.retainedReplayBytes(); retained > DefaultMaximumTerminalReplayBytes {
		t.Fatalf("after %d finished processes with %d output bytes each the supervisor retains %d replay bytes, want at most %d",
			runs, len(output), retained, DefaultMaximumTerminalReplayBytes)
	}
	if _, err := supervisor.Wait(context.Background(), handles[runs-1]); err != nil {
		t.Fatalf("Wait(newest) error = %v", err)
	}
	if _, err := supervisor.Wait(context.Background(), handles[0]); !errors.Is(err, ErrProcessExpired) {
		t.Fatalf("Wait(oldest) error = %v, want ErrProcessExpired", err)
	}
}

// A single finished record larger than the byte bound stays readable.
func TestSupervisorKeepsNewestFinishedRecordAboveReplayByteBound(t *testing.T) {
	t.Parallel()
	supervisor, runner := newRetentionSupervisor(t, func(config *Config) {
		config.MaximumTerminalReplayBytes = 1
	})
	first := runToCompletion(t, supervisor, runner, 0)
	if _, err := supervisor.Wait(context.Background(), first); err != nil {
		t.Fatalf("Wait(only finished record) error = %v", err)
	}
	second := runToCompletion(t, supervisor, runner, 1)
	if _, err := supervisor.Wait(context.Background(), second); err != nil {
		t.Fatalf("Wait(newest) error = %v", err)
	}
	if !supervisor.Expired(first) {
		t.Fatal("older finished record above the byte bound was kept")
	}
}

func TestNewSupervisorRejectsNegativeTerminalReplayBytes(t *testing.T) {
	t.Parallel()
	_, err := NewSupervisor(Config{
		Authority:     LaunchAuthority{SandboxID: "retention", Generation: 1},
		WorkspaceRoot: "/workspace", Commands: map[string]string{"tool": "/bin/tool"},
		Runner: NewFakeRunner(), ReplayLimitBytes: 1 << 20, ReplayLimitEvents: 128,
		SubscriberBuffer: 4, ReadChunkBytes: 4096, MaximumTerminalReplayBytes: -1,
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewSupervisor(negative terminal replay bytes) error = %v, want ErrInvalidConfig", err)
	}
}
