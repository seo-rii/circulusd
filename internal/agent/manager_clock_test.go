package agent

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestManagerRequestClockDoesNotExpireShards(t *testing.T) {
	t.Parallel()
	launcher := &fakeLauncher{}
	limits := lifecycleLimits()
	limits.MaximumSessions = 1
	manager := mustManager(t, launcher, limits)
	now := time.Unix(2_000_010_900, 0).UTC()
	useManagerClock(manager, now)
	tenantRequest := baseRequest(t, "tenant-a", "clock-tenant", 1, now)
	tenantRequest.Profile.ProcessScope = ScopeTenant
	tenantRequest.TrustClass = TrustTenantReviewed
	mustAcquire(t, manager, tenantRequest)
	mustAcquire(t, manager, baseRequest(t, "tenant-b", "clock-shared-1", 1, now))
	mustAcquire(t, manager, baseRequest(t, "tenant-c", "clock-shared-2", 1, now))

	// One caller stamps its request two hours ahead. Its admission time is
	// its own business; it must not age the node's shards.
	skewed := mustAcquire(t, manager, baseRequest(t, "tenant-d", "clock-skewed", 1, now.Add(2*time.Hour)))
	if !skewed.AdmittedAt.Equal(now.Add(2 * time.Hour)) {
		t.Fatalf("AdmittedAt = %v, want the request's own time", skewed.AdmittedAt)
	}
	if snapshot := manager.Snapshot(); snapshot.DrainingShards != 0 || snapshot.Shards != 4 {
		t.Fatalf("snapshot after a skewed request = %#v, want four shards and none draining", snapshot)
	}
	if specs := launcher.launchSpecs(); !specs[len(specs)-1].CreatedAt.Equal(now) {
		t.Fatalf("CreatedAt = %v, want the Manager clock %v", specs[len(specs)-1].CreatedAt, now)
	}
	if err := manager.Sweep(context.Background(), now.Add(time.Minute)); err != nil {
		t.Fatalf("Sweep() error = %v", err)
	}
	if _, stops := launcher.counts(); len(stops) != 0 {
		t.Fatalf("stops = %#v, want none", stops)
	}
}

func TestManagerChecksLifetimeBeforeAdoptingSharedLaunch(t *testing.T) {
	t.Parallel()
	limits := lifecycleLimits()
	for _, age := range []time.Duration{limits.MaximumLifetime - time.Nanosecond, limits.MaximumLifetime, 2 * limits.MaximumLifetime} {
		t.Run(age.String(), func(t *testing.T) {
			launcher := &fakeLauncher{startGate: make(chan struct{})}
			manager := mustManager(t, launcher, limits)
			defer manager.Shutdown(context.Background())
			now := time.Unix(2_000_010_950, 0).UTC()
			clock := useManagerClock(manager, now)
			requests := []PlacementRequest{
				baseRequest(t, "tenant-a", "late-start-first", 1, now),
				baseRequest(t, "tenant-b", "late-start-second", 1, now),
			}
			results := make(chan error, len(requests))
			for index, request := range requests {
				go func() {
					_, err := manager.Acquire(t.Context(), request)
					results <- err
				}()
				waitForPendingLaunchWaiters(t, manager, request.SessionID, index+1)
			}

			// The requests keep their original admission times. Only the
			// manager's clock advances while both callers wait for one start.
			clock.set(now.Add(age))
			close(launcher.startGate)
			if age < limits.MaximumLifetime {
				for range requests {
					if err := receiveError(t, results); err != nil {
						t.Fatalf("Acquire(before expiry) error = %v", err)
					}
				}
				if snapshot := manager.Snapshot(); snapshot.Shards != 1 || snapshot.ResidentSessions != len(requests) {
					t.Fatalf("before expiry: %#v, want both sessions on one shard", snapshot)
				}
				return
			}

			for range requests {
				if err := receiveError(t, results); !errors.Is(err, ErrCapacity) {
					t.Fatalf("Acquire(expired launch) error = %v, want ErrCapacity", err)
				}
			}
			if snapshot := manager.Snapshot(); snapshot != (ManagerSnapshot{}) {
				t.Fatalf("expired launch retained shard or sessions: %#v", snapshot)
			}
			waitForFakeStops(t, launcher, 1)
			if starts, stops := launcher.counts(); starts != 1 || len(stops) != 1 {
				t.Fatalf("starts = %d, stops = %v, want one rejected shared launch", starts, stops)
			}

			// A failed launch never admitted either placement generation.
			// Retrying it starts a fresh process after the original cleanup.
			retry := mustAcquire(t, manager, requests[0])
			specs := launcher.launchSpecs()
			if retry.Replayed || len(specs) != 2 || specs[1].ShardGeneration <= specs[0].ShardGeneration || !specs[1].CreatedAt.Equal(clock.read()) {
				t.Fatalf("retry = %#v, specs = %#v, want a fresh process", retry, specs)
			}
		})
	}
}
