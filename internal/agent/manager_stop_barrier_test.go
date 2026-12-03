package agent

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/identity"
)

// barrierStopLauncher starts processes whose Stop blocks until released, and
// whose first process can be given a wrong shard generation so the Manager
// rejects it and stops it with a terminal cleanup failure.
type barrierStopLauncher struct {
	mu             sync.Mutex
	specs          []ShardSpec
	rejectFirst    bool
	stopEntered    chan string
	stopRelease    chan struct{}
	blockShardStop string
}

type barrierStopProcess struct {
	spec       ShardSpec
	generation ShardGeneration
	launcher   *barrierStopLauncher
	terminal   bool
}

func (launcher *barrierStopLauncher) Start(_ context.Context, spec ShardSpec) (ShardProcess, error) {
	launcher.mu.Lock()
	defer launcher.mu.Unlock()
	launcher.specs = append(launcher.specs, spec)
	process := &barrierStopProcess{spec: spec, generation: spec.ShardGeneration, launcher: launcher}
	if launcher.rejectFirst && len(launcher.specs) == 1 {
		process.generation++
		process.terminal = true
	}
	return process, nil
}

func (launcher *barrierStopLauncher) launchedSpecs() []ShardSpec {
	launcher.mu.Lock()
	defer launcher.mu.Unlock()
	return append([]ShardSpec(nil), launcher.specs...)
}

func (process *barrierStopProcess) ID() string { return process.spec.ShardID }

func (process *barrierStopProcess) AgentInstanceID() identity.ID {
	return process.spec.AgentInstanceID
}

func (process *barrierStopProcess) ShardGeneration() ShardGeneration { return process.generation }

func (*barrierStopProcess) Exited() <-chan struct{} { return neverExitedShard }

func (process *barrierStopProcess) Stop(context.Context) error {
	if process.terminal {
		return fmt.Errorf("test: process cannot be reclaimed: %w", ErrTerminalShardCleanup)
	}
	launcher := process.launcher
	launcher.mu.Lock()
	block := launcher.blockShardStop == process.spec.ShardID
	launcher.mu.Unlock()
	if block {
		launcher.stopEntered <- process.spec.ShardID
		<-launcher.stopRelease
	}
	return nil
}

func TestManagerSiblingShardCleanupDoesNotDelayAdmission(t *testing.T) {
	t.Parallel()
	launcher := &barrierStopLauncher{stopEntered: make(chan string, 1), stopRelease: make(chan struct{})}
	limits := lifecycleLimits()
	limits.MaximumSessions = 1
	manager := mustManager(t, launcher, limits)
	now := time.Unix(2_000_010_900, 0).UTC()
	first := mustAcquire(t, manager, baseRequest(t, "tenant-a", "barrier-first", 1, now))
	second := mustAcquire(t, manager, baseRequest(t, "tenant-b", "barrier-second", 1, now))
	if first.ShardID == second.ShardID {
		t.Fatalf("both sessions share shard %q, want two shards", first.ShardID)
	}
	for _, placement := range []Placement{first, second} {
		if err := manager.Release(context.Background(), ReleaseRequest{SessionID: placement.SessionID, PlacementGeneration: 1}); err != nil {
			t.Fatalf("Release(%s) error = %v", placement.SessionID, err)
		}
	}

	// The first shard is drained and its stop hangs, as a SIGTERM grace
	// period and drain would. The second shard stays healthy and empty.
	launcher.mu.Lock()
	launcher.blockShardStop = first.ShardID
	launcher.mu.Unlock()
	observeResult := make(chan error, 1)
	go func() {
		observeResult <- manager.Observe(ShardObservation{
			AgentInstanceID: manager.agentInstanceID, ShardID: first.ShardID,
			ShardGeneration: launcher.launchedSpecs()[0].ShardGeneration, ObservationSequence: 1,
			ObservedAt: now, HeapPressure: true,
		})
	}()
	select {
	case <-launcher.stopEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("drained shard stop did not start")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	third, err := manager.Acquire(ctx, baseRequest(t, "tenant-c", "barrier-third", 1, now))
	close(launcher.stopRelease)
	if err != nil {
		t.Fatalf("Acquire() while a sibling shard stops error = %v, want placement on the healthy shard", err)
	}
	if third.ShardID != second.ShardID {
		t.Fatalf("Acquire() shard = %q, want the healthy sibling %q", third.ShardID, second.ShardID)
	}
	if err := receiveError(t, observeResult); err != nil {
		t.Fatalf("Observe() error = %v", err)
	}
}

func TestManagerTerminalCleanupOfARetrySlotDoesNotBlockItsScope(t *testing.T) {
	t.Parallel()
	launcher := &barrierStopLauncher{rejectFirst: true}
	manager := mustManager(t, launcher, lifecycleLimits())
	now := time.Unix(2_000_011_000, 0).UTC()
	if _, err := manager.Acquire(context.Background(), baseRequest(t, "tenant-a", "terminal-first", 1, now)); !errors.Is(err, ErrTerminalShardCleanup) {
		t.Fatalf("Acquire(rejected launch) error = %v, want the terminal cleanup failure", err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		placement, err := manager.Acquire(context.Background(), baseRequest(t, "tenant-b", fmt.Sprintf("terminal-next-%d", attempt), 1, now))
		if err != nil {
			t.Fatalf("Acquire(after terminal cleanup, attempt %d) error = %v, want a fresh shard", attempt, err)
		}
		if rejected := launcher.launchedSpecs()[0].ShardID; placement.ShardID == rejected {
			t.Fatalf("Acquire() placed on shard %q, whose cleanup failed terminally", rejected)
		}
	}
}
