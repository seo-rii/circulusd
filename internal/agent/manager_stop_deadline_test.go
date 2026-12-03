package agent

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/identity"
)

// hangingStopLauncher starts processes whose first Stop call hangs until its
// context ends; later calls succeed.
type hangingStopLauncher struct {
	mu    sync.Mutex
	stops int
}

type hangingStopProcess struct {
	spec     ShardSpec
	launcher *hangingStopLauncher
}

func (launcher *hangingStopLauncher) Start(_ context.Context, spec ShardSpec) (ShardProcess, error) {
	return &hangingStopProcess{spec: spec, launcher: launcher}, nil
}

func (launcher *hangingStopLauncher) stopCalls() int {
	launcher.mu.Lock()
	defer launcher.mu.Unlock()
	return launcher.stops
}

func (process *hangingStopProcess) ID() string { return process.spec.ShardID }

func (process *hangingStopProcess) AgentInstanceID() identity.ID {
	return process.spec.AgentInstanceID
}

func (process *hangingStopProcess) ShardGeneration() ShardGeneration {
	return process.spec.ShardGeneration
}

func (*hangingStopProcess) Exited() <-chan struct{} { return neverExitedShard }

func (process *hangingStopProcess) Stop(ctx context.Context) error {
	process.launcher.mu.Lock()
	process.launcher.stops++
	first := process.launcher.stops == 1
	process.launcher.mu.Unlock()
	if first {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func TestManagerHungStopDoesNotStallTheSweeper(t *testing.T) {
	t.Parallel()
	launcher := &hangingStopLauncher{}
	manager := mustManager(t, launcher, lifecycleLimits())
	manager.stopTimeout = 50 * time.Millisecond
	now := time.Unix(2_000_011_100, 0).UTC()
	request := baseRequest(t, "tenant-a", "hung-stop-session", 1, now)
	mustAcquire(t, manager, request)
	if err := manager.Release(context.Background(), ReleaseRequest{SessionID: request.SessionID, PlacementGeneration: 1}); err != nil {
		t.Fatalf("Release() error = %v", err)
	}

	ticks := make(chan time.Time)
	reported := make(chan error, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- manager.RunSweeper(ctx, ticks, func(err error) { reported <- err })
	}()
	for _, tick := range []time.Time{now.Add(2 * time.Hour), now.Add(2*time.Hour + time.Minute), now.Add(2*time.Hour + 2*time.Minute)} {
		select {
		case ticks <- tick:
		case <-time.After(3 * time.Second):
			t.Fatalf("sweeper did not take tick %v; stop calls = %d", tick, launcher.stopCalls())
		}
	}
	select {
	case err := <-reported:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("reported sweep error = %v, want the stop deadline", err)
		}
	default:
		t.Fatal("the hung stop was not reported")
	}
	if calls := launcher.stopCalls(); calls != 2 {
		t.Fatalf("stop calls = %d, want the hung stop and one retry", calls)
	}
	cancel()
	if err := receiveError(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunSweeper() error = %v, want context.Canceled", err)
	}
	manager.mu.Lock()
	pending := len(manager.pendingStops)
	manager.mu.Unlock()
	if pending != 0 {
		t.Fatalf("pending stops = %d, want the retried stop to have succeeded", pending)
	}
}
