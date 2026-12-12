package agent

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/identity"
)

var errScopedStop = errors.New("test: scoped stop failed")

// scopedStopLauncher starts fakeProcess-shaped shards whose Stop fails a
// configured number of times for one scope key.
type scopedStopLauncher struct {
	mu            sync.Mutex
	failScope     string
	failRemaining int
	stops         []string
	processes     []*scopedStopProcess
}

type scopedStopProcess struct {
	spec     ShardSpec
	launcher *scopedStopLauncher
}

func (launcher *scopedStopLauncher) Start(_ context.Context, spec ShardSpec) (ShardProcess, error) {
	process := &scopedStopProcess{spec: spec, launcher: launcher}
	launcher.mu.Lock()
	launcher.processes = append(launcher.processes, process)
	launcher.mu.Unlock()
	return process, nil
}

func (launcher *scopedStopLauncher) stopSnapshot() []string {
	launcher.mu.Lock()
	defer launcher.mu.Unlock()
	return append([]string(nil), launcher.stops...)
}

func (process *scopedStopProcess) ID() string { return process.spec.ShardID }

func (process *scopedStopProcess) AgentInstanceID() identity.ID { return process.spec.AgentInstanceID }

func (process *scopedStopProcess) ShardGeneration() ShardGeneration {
	return process.spec.ShardGeneration
}

func (*scopedStopProcess) Exited() <-chan struct{} { return neverExitedShard }

func (process *scopedStopProcess) Stop(context.Context) error {
	launcher := process.launcher
	launcher.mu.Lock()
	defer launcher.mu.Unlock()
	launcher.stops = append(launcher.stops, process.spec.ShardID)
	if process.spec.ScopeKey == launcher.failScope && launcher.failRemaining > 0 {
		launcher.failRemaining--
		return errScopedStop
	}
	return nil
}

type nilExitProcess struct{ *fakeProcess }

func (nilExitProcess) Exited() <-chan struct{} { return nil }

type nilExitLauncher struct{ inner *fakeLauncher }

func (launcher nilExitLauncher) Start(ctx context.Context, spec ShardSpec) (ShardProcess, error) {
	process, err := launcher.inner.Start(ctx, spec)
	if err != nil {
		return nil, err
	}
	return nilExitProcess{process.(*fakeProcess)}, nil
}

type exitedBeforePlacementLauncher struct{ inner *fakeLauncher }

func (launcher exitedBeforePlacementLauncher) Start(ctx context.Context, spec ShardSpec) (ShardProcess, error) {
	process, err := launcher.inner.Start(ctx, spec)
	if err != nil {
		return nil, err
	}
	process.(*fakeProcess).exit()
	return process, nil
}

func lifecycleLimits() Limits {
	return Limits{
		MaximumSessions: 4, MemoryLimitBytes: 1_000, AdmissionMemoryWatermarkBytes: 800,
		MaximumLifetime: time.Hour, DrainGracePeriod: time.Minute,
	}
}

// managerTestClock is a Manager clock that tests move by hand.
type managerTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *managerTestClock) set(now time.Time) {
	clock.mu.Lock()
	clock.now = now
	clock.mu.Unlock()
}

func (clock *managerTestClock) read() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

// useManagerClock replaces the Manager's clock before the first Acquire.
func useManagerClock(manager *Manager, now time.Time) *managerTestClock {
	clock := &managerTestClock{now: now}
	manager.mu.Lock()
	manager.now = clock.read
	manager.mu.Unlock()
	return clock
}

func waitForManagerShards(t *testing.T, manager *Manager, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for manager.Snapshot().Shards != want {
		if time.Now().After(deadline) {
			t.Fatalf("manager shards = %d, want %d", manager.Snapshot().Shards, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func waitForFakeStops(t *testing.T, launcher *fakeLauncher, want int) []string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, stops := launcher.counts()
		if len(stops) >= want {
			return stops
		}
		if time.Now().After(deadline) {
			t.Fatalf("stops = %#v, want %d", stops, want)
		}
		time.Sleep(time.Millisecond)
	}
}

// waitForSettledStops waits until want cleanup epochs have finished and stay
// recorded because they failed.
func waitForSettledStops(t *testing.T, manager *Manager, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		manager.mu.Lock()
		settled := 0
		for _, pending := range manager.pendingStops {
			if channelClosed(pending.done) {
				settled++
			}
		}
		manager.mu.Unlock()
		if settled >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("settled failed stops = %d, want %d", settled, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestManagerFailsResidentSessionsWhenShardProcessExits(t *testing.T) {
	t.Parallel()
	launcher := &fakeLauncher{}
	manager := mustManager(t, launcher, lifecycleLimits())
	now := time.Unix(2_000_010_000, 0).UTC()
	requestA := baseRequest(t, "tenant-a", "exit-session-a", 1, now)
	requestB := baseRequest(t, "tenant-b", "exit-session-b", 1, now)
	first := mustAcquire(t, manager, requestA)
	if second := mustAcquire(t, manager, requestB); second.ShardID != first.ShardID {
		t.Fatalf("shared placements used %q and %q", first.ShardID, second.ShardID)
	}
	spec := launcher.launchSpecs()[0]

	launcher.startedProcesses()[0].exit()
	waitForManagerShards(t, manager, 0)
	if stops := waitForFakeStops(t, launcher, 1); stops[0] != first.ShardID {
		t.Fatalf("stops = %#v, want cleanup of exited shard %q", stops, first.ShardID)
	}
	if snapshot := manager.Snapshot(); snapshot.ResidentSessions != 0 || snapshot.ResidentMemoryReservationBytes != 0 {
		t.Fatalf("snapshot after exit = %#v, want no resident sessions", snapshot)
	}

	if placement, err := manager.Acquire(context.Background(), requestA); !errors.Is(err, ErrShardLost) || placement != (Placement{}) {
		t.Fatalf("Acquire(replay on exited shard) = %#v, %v; want ErrShardLost", placement, err)
	}
	if err := manager.Observe(ShardObservation{
		AgentInstanceID: spec.AgentInstanceID, ShardID: first.ShardID, ShardGeneration: spec.ShardGeneration,
		ObservationSequence: 1, RSSBytes: 1, ObservedAt: now,
	}); !errors.Is(err, ErrShardNotFound) {
		t.Fatalf("Observe(exited shard) error = %v, want ErrShardNotFound", err)
	}

	fresh := mustAcquire(t, manager, baseRequest(t, "tenant-c", "exit-session-c", 1, now))
	if fresh.ShardID == first.ShardID {
		t.Fatal("new session was routed to the exited shard")
	}
	requestA.PlacementGeneration = 2
	if retried := mustAcquire(t, manager, requestA); retried.ShardID != fresh.ShardID {
		t.Fatalf("newer generation placed on %q, want live shard %q", retried.ShardID, fresh.ShardID)
	}
	if err := manager.Release(context.Background(), ReleaseRequest{SessionID: requestB.SessionID, PlacementGeneration: 1}); err != nil {
		t.Fatalf("Release(lost generation) error = %v", err)
	}
	if _, err := manager.Acquire(context.Background(), requestB); !errors.Is(err, ErrStalePlacement) {
		t.Fatalf("Acquire(released lost generation) error = %v, want ErrStalePlacement", err)
	}
	if starts, _ := launcher.counts(); starts != 2 {
		t.Fatalf("starts = %d, want 2", starts)
	}
}

func TestManagerReplayDetectsExitBeforeWatcherRuns(t *testing.T) {
	t.Parallel()
	launcher := &fakeLauncher{}
	manager := mustManager(t, launcher, lifecycleLimits())
	now := time.Unix(2_000_010_050, 0).UTC()
	first := baseRequest(t, "tenant-a", "replay-first", 1, now)
	second := baseRequest(t, "tenant-b", "replay-second", 1, now)
	placement := mustAcquire(t, manager, first)
	if other := mustAcquire(t, manager, second); other.ShardID != placement.ShardID {
		t.Fatal("expected two residents on the same shard")
	}

	// The watcher only retires the exact pointer it was given. An identical
	// copy leaves Acquire in charge of noticing the closed exit channel,
	// deterministically exercising the interval before the watcher runs.
	manager.mu.Lock()
	unwatched := *manager.shards[placement.ShardID]
	manager.shards[placement.ShardID] = &unwatched
	manager.mu.Unlock()
	launcher.startedProcesses()[0].exit()

	for _, request := range []PlacementRequest{first, second, first} {
		if got, err := manager.Acquire(context.Background(), request); !errors.Is(err, ErrShardLost) || got != (Placement{}) {
			t.Fatalf("Acquire(%s) = %#v, %v, want no placement and ErrShardLost", request.SessionID, got, err)
		}
		if snapshot := manager.Snapshot(); snapshot != (ManagerSnapshot{}) {
			t.Fatalf("after replay: %#v, want all residents and reservations removed", snapshot)
		}
	}
	waitForFakeStops(t, launcher, 1)
	waitForManagerLedger(t, manager, "after replay detected exit")
	if starts, stops := launcher.counts(); starts != 1 || len(stops) != 1 || stops[0] != placement.ShardID {
		t.Fatalf("starts = %d, stops = %v, want one launch and cleanup", starts, stops)
	}
}

func TestManagerRejectsShardProcessWithoutExitNotification(t *testing.T) {
	t.Parallel()
	inner := &fakeLauncher{}
	manager := mustManager(t, nilExitLauncher{inner: inner}, lifecycleLimits())
	request := baseRequest(t, "tenant-a", "nil-exit-session", 1, time.Unix(2_000_010_100, 0).UTC())
	if placement, err := manager.Acquire(context.Background(), request); !errors.Is(err, ErrInvalidConfig) || placement != (Placement{}) {
		t.Fatalf("Acquire() = %#v, %v; want ErrInvalidConfig", placement, err)
	}
	if _, stops := inner.counts(); len(stops) != 1 {
		t.Fatalf("stops = %#v, want the rejected process stopped", stops)
	}
	if snapshot := manager.Snapshot(); snapshot.Shards != 0 || snapshot.ResidentSessions != 0 {
		t.Fatalf("snapshot = %#v, want empty", snapshot)
	}
}

func TestManagerRejectsLaunchWhoseProcessExitedBeforePlacement(t *testing.T) {
	t.Parallel()
	inner := &fakeLauncher{}
	manager := mustManager(t, exitedBeforePlacementLauncher{inner: inner}, lifecycleLimits())
	request := baseRequest(t, "tenant-a", "early-exit-session", 1, time.Unix(2_000_010_200, 0).UTC())
	if placement, err := manager.Acquire(context.Background(), request); !errors.Is(err, ErrShardLost) || placement != (Placement{}) {
		t.Fatalf("Acquire() = %#v, %v; want ErrShardLost", placement, err)
	}
	waitForFakeStops(t, inner, 1)
	if snapshot := manager.Snapshot(); snapshot.Shards != 0 || snapshot.ResidentSessions != 0 {
		t.Fatalf("snapshot = %#v, want empty", snapshot)
	}
}

func TestManagerSweepForceRecyclesExpiredShardAfterDrainGrace(t *testing.T) {
	t.Parallel()
	launcher := &fakeLauncher{}
	manager := mustManager(t, launcher, lifecycleLimits())
	now := time.Unix(2_000_010_300, 0).UTC()
	useManagerClock(manager, now)
	request := baseRequest(t, "tenant-a", "expiring-session", 1, now)
	placement := mustAcquire(t, manager, request)

	for _, at := range []time.Time{now.Add(30 * time.Minute), now.Add(time.Hour), now.Add(time.Hour + 59*time.Second)} {
		if err := manager.Sweep(context.Background(), at); err != nil {
			t.Fatalf("Sweep(%v) error = %v", at, err)
		}
		if _, stops := launcher.counts(); len(stops) != 0 {
			t.Fatalf("Sweep(%v) stopped %#v before the drain deadline", at, stops)
		}
	}
	if snapshot := manager.Snapshot(); snapshot.Shards != 1 || snapshot.DrainingShards != 1 || snapshot.ResidentSessions != 1 {
		t.Fatalf("snapshot inside drain grace = %#v, want one draining resident shard", snapshot)
	}
	if err := manager.Sweep(context.Background(), now.Add(time.Hour+time.Minute)); err != nil {
		t.Fatalf("Sweep(drain deadline) error = %v", err)
	}
	if _, stops := launcher.counts(); len(stops) != 1 || stops[0] != placement.ShardID {
		t.Fatalf("stops = %#v, want forced recycle of %q", stops, placement.ShardID)
	}
	if snapshot := manager.Snapshot(); snapshot.Shards != 0 || snapshot.ResidentSessions != 0 {
		t.Fatalf("snapshot after forced recycle = %#v, want empty", snapshot)
	}
	if _, err := manager.Acquire(context.Background(), request); !errors.Is(err, ErrShardLost) {
		t.Fatalf("Acquire(recycled generation) error = %v, want ErrShardLost", err)
	}
	if err := manager.Release(context.Background(), ReleaseRequest{SessionID: request.SessionID, PlacementGeneration: 1}); err != nil {
		t.Fatalf("Release(recycled generation) error = %v", err)
	}
}

func TestManagerSweepForceRecyclesOOMObservedShard(t *testing.T) {
	t.Parallel()
	launcher := &fakeLauncher{}
	manager := mustManager(t, launcher, lifecycleLimits())
	now := time.Unix(2_000_010_400, 0).UTC()
	useManagerClock(manager, now)
	placement := mustAcquire(t, manager, baseRequest(t, "tenant-a", "oom-session", 1, now))
	spec := launcher.launchSpecs()[0]
	if err := manager.Observe(ShardObservation{
		AgentInstanceID: spec.AgentInstanceID, ShardID: placement.ShardID, ShardGeneration: spec.ShardGeneration,
		ObservationSequence: 1, RSSBytes: 100, OOMObserved: true, ObservedAt: now,
	}); err != nil {
		t.Fatalf("Observe(OOM) error = %v", err)
	}
	sweepAt := now.Add(time.Second)
	if err := manager.Sweep(context.Background(), sweepAt); err != nil {
		t.Fatalf("Sweep(first) error = %v", err)
	}
	if _, stops := launcher.counts(); len(stops) != 0 {
		t.Fatalf("OOM shard stopped before its drain grace: %#v", stops)
	}
	if err := manager.Sweep(context.Background(), sweepAt.Add(time.Minute)); err != nil {
		t.Fatalf("Sweep(deadline) error = %v", err)
	}
	if _, stops := launcher.counts(); len(stops) != 1 || stops[0] != placement.ShardID {
		t.Fatalf("stops = %#v, want forced recycle of OOM shard %q", stops, placement.ShardID)
	}
}

func TestManagerSweepStopsEmptyExpiredShardWithoutAcquire(t *testing.T) {
	t.Parallel()
	launcher := &fakeLauncher{}
	manager := mustManager(t, launcher, lifecycleLimits())
	now := time.Unix(2_000_010_500, 0).UTC()
	useManagerClock(manager, now)
	request := baseRequest(t, "tenant-a", "idle-session", 1, now)
	placement := mustAcquire(t, manager, request)
	if err := manager.Release(context.Background(), ReleaseRequest{SessionID: request.SessionID, PlacementGeneration: 1}); err != nil {
		t.Fatalf("Release() error = %v", err)
	}
	if _, stops := launcher.counts(); len(stops) != 0 {
		t.Fatalf("idle shared shard stopped on release: %#v", stops)
	}
	if err := manager.Sweep(context.Background(), now.Add(time.Hour)); err != nil {
		t.Fatalf("Sweep() error = %v", err)
	}
	if _, stops := launcher.counts(); len(stops) != 1 || stops[0] != placement.ShardID {
		t.Fatalf("stops = %#v, want expired idle shard %q", stops, placement.ShardID)
	}
}

func TestManagerRunSweeperUsesInjectedTicks(t *testing.T) {
	t.Parallel()
	launcher := &fakeLauncher{}
	manager := mustManager(t, launcher, lifecycleLimits())
	now := time.Unix(2_000_010_600, 0).UTC()
	useManagerClock(manager, now)
	mustAcquire(t, manager, baseRequest(t, "tenant-a", "ticked-session", 1, now))
	ticks := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- manager.RunSweeper(ctx, ticks, nil) }()
	ticks <- now.Add(time.Minute)
	ticks <- now.Add(2 * time.Hour)
	waitForFakeStops(t, launcher, 1)
	cancel()
	if err := receiveError(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunSweeper() error = %v, want context.Canceled", err)
	}
	if err := manager.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	closedTicks := make(chan time.Time, 1)
	closedTicks <- now.Add(3 * time.Hour)
	if err := manager.RunSweeper(context.Background(), closedTicks, nil); !errors.Is(err, ErrManagerClosed) {
		t.Fatalf("RunSweeper(after shutdown) error = %v, want ErrManagerClosed", err)
	}
}

func TestManagerExpiredStopFailureInAnotherScopeDoesNotFailAcquire(t *testing.T) {
	t.Parallel()
	launcher := &scopedStopLauncher{}
	manager := mustManager(t, launcher, lifecycleLimits())
	now := time.Unix(2_000_010_700, 0).UTC()
	clock := useManagerClock(manager, now)
	tenantRequest := baseRequest(t, "tenant-a", "tenant-scope-session", 1, now)
	tenantRequest.Profile.ProcessScope = ScopeTenant
	tenantRequest.TrustClass = TrustTenantReviewed
	tenantPlacement := mustAcquire(t, manager, tenantRequest)
	if err := manager.Release(context.Background(), ReleaseRequest{SessionID: tenantRequest.SessionID, PlacementGeneration: 1}); err != nil {
		t.Fatalf("Release(tenant) error = %v", err)
	}
	launcher.mu.Lock()
	launcher.failScope = launcher.processes[0].spec.ScopeKey
	launcher.failRemaining = 1
	launcher.mu.Unlock()

	later := now.Add(2 * time.Hour)
	clock.set(later)
	shared := mustAcquire(t, manager, baseRequest(t, "tenant-b", "shared-scope-session", 1, later))
	if shared.ShardID == tenantPlacement.ShardID {
		t.Fatal("shared session reused the tenant shard")
	}
	waitForSettledStops(t, manager, 1)
	if stops := launcher.stopSnapshot(); len(stops) != 1 || stops[0] != tenantPlacement.ShardID {
		t.Fatalf("stops = %#v, want the expired tenant shard %q", stops, tenantPlacement.ShardID)
	}

	// The failed cleanup still belongs to its own scope and to Sweep.
	if err := manager.Sweep(context.Background(), later); err != nil {
		t.Fatalf("Sweep(retry failed stop) error = %v", err)
	}
	if stops := launcher.stopSnapshot(); len(stops) != 2 || stops[0] != tenantPlacement.ShardID || stops[1] != tenantPlacement.ShardID {
		t.Fatalf("stops = %#v, want one failed and one retried stop of %q", stops, tenantPlacement.ShardID)
	}
	tenantRequest.PlacementGeneration = 2
	tenantRequest.Now = later
	if replacement := mustAcquire(t, manager, tenantRequest); replacement.ShardID == tenantPlacement.ShardID {
		t.Fatal("tenant session reused its expired shard")
	}
}

func TestManagerExpiredStopFailureInSameScopeDoesNotFailSiblingAcquire(t *testing.T) {
	t.Parallel()
	launcher := &scopedStopLauncher{}
	manager := mustManager(t, launcher, lifecycleLimits())
	now := time.Unix(2_000_010_800, 0).UTC()
	clock := useManagerClock(manager, now)
	request := baseRequest(t, "tenant-a", "same-scope-session", 1, now)
	expired := mustAcquire(t, manager, request)
	if err := manager.Release(context.Background(), ReleaseRequest{SessionID: request.SessionID, PlacementGeneration: 1}); err != nil {
		t.Fatalf("Release() error = %v", err)
	}
	launcher.mu.Lock()
	launcher.failScope = launcher.processes[0].spec.ScopeKey
	launcher.failRemaining = 1
	launcher.mu.Unlock()
	clock.set(now.Add(2 * time.Hour))
	later := now.Add(2 * time.Hour)
	next, err := manager.Acquire(context.Background(), baseRequest(t, "tenant-b", "same-scope-next", 1, later))
	if err != nil {
		t.Fatalf("Acquire(same scope after failed expired stop) error = %v, want a fresh shard", err)
	}
	if next.ShardID == expired.ShardID {
		t.Fatal("same-scope session reused the expired shard")
	}

	// The failed cleanup of the expired shard still belongs to Sweep.
	waitForSettledStops(t, manager, 1)
	if err := manager.Sweep(context.Background(), later); err != nil {
		t.Fatalf("Sweep(retry failed stop) error = %v", err)
	}
	if stops := launcher.stopSnapshot(); len(stops) != 2 || stops[0] != expired.ShardID || stops[1] != expired.ShardID {
		t.Fatalf("stops = %#v, want one failed and one retried stop of %q", stops, expired.ShardID)
	}
}
