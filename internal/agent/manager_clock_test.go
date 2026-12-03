package agent

import (
	"context"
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
