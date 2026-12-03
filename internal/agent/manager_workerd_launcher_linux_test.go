//go:build linux

package agent

import (
	"context"
	"errors"
	"slices"
	"syscall"
	"testing"
	"time"
)

// TestManagerDrivesTheRealWorkerdLauncher composes Manager with the
// production adapter and WorkerdProcessLauncher (only the process starter is
// fake) and walks a shard through launch, crash, replacement and shutdown.
func TestManagerDrivesTheRealWorkerdLauncher(t *testing.T) {
	crashing := newFakeWorkerdProcess(30_001, true)
	replacement := newFakeWorkerdProcess(30_002, true)
	starter := &recordingWorkerdStarter{processes: []*fakeWorkerdProcess{crashing, replacement}}
	_, launcher := newWorkerdLauncherFixture(t, starter, WorkerdReadinessProbeFunc(func(context.Context, WorkerdProcessInfo) error { return nil }))
	adapter, err := newWorkerdManagerLauncher(launcher, []string{"serve", "config.capnp"})
	if err != nil {
		t.Fatalf("newWorkerdManagerLauncher() error = %v", err)
	}
	manager := mustManager(t, adapter, lifecycleLimits())
	now := time.Unix(2_000_011_500, 0).UTC()

	request := baseRequest(t, "tenant-real", "real-launcher-session", 1, now)
	first := mustAcquire(t, manager, request)
	commands := starter.commandSnapshot()
	if len(commands) != 1 || commands[0].ShardID != first.ShardID || commands[0].AgentInstanceID != manager.agentInstanceID ||
		!slices.Equal(commands[0].Arguments, []string{"serve", "config.capnp"}) {
		t.Fatalf("launch commands = %+v, want one start of shard %q with the fixed arguments", commands, first.ShardID)
	}

	// The workerd process dies on its own. The Manager learns it through the
	// launcher's exit notification, fences the resident generation and
	// cleans the shard up.
	crashing.finish(errors.New("test: workerd crashed"))
	waitForManagerShards(t, manager, 0)
	if _, err := manager.Acquire(context.Background(), request); !errors.Is(err, ErrShardLost) {
		t.Fatalf("Acquire(crashed generation) error = %v, want ErrShardLost", err)
	}
	if err := manager.Release(context.Background(), ReleaseRequest{SessionID: request.SessionID, PlacementGeneration: 1}); err != nil {
		t.Fatalf("Release(crashed generation) error = %v", err)
	}

	request.PlacementGeneration = 2
	second := mustAcquire(t, manager, request)
	commands = starter.commandSnapshot()
	if len(commands) != 2 || commands[1].ShardID != second.ShardID || commands[1].ShardGeneration <= commands[0].ShardGeneration {
		t.Fatalf("launch commands = %+v, want a fresh generation for shard %q", commands, second.ShardID)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := manager.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	if signals := replacement.signalSnapshot(); len(signals) == 0 || signals[0] != syscall.SIGTERM {
		t.Fatalf("replacement signals = %v, want a graceful stop starting with SIGTERM", signals)
	}
	select {
	case <-replacement.exit:
	default:
		t.Fatal("Shutdown() returned while the replacement workerd was still running")
	}
}
