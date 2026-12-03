package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/identity"
)

func TestManagerNewerGenerationCannotMoveASessionToAnotherTenant(t *testing.T) {
	t.Parallel()
	for _, profile := range []PlacementProfile{
		{ProcessScope: ScopeShared, OuterIsolation: IsolationNone},
		{ProcessScope: ScopeTenant, OuterIsolation: IsolationNone},
	} {
		launcher := &fakeLauncher{}
		manager := mustManager(t, launcher, lifecycleLimits())
		now := time.Unix(2_000_011_400, 0).UTC()
		request := baseRequest(t, "tenant-owner", "tenant-bound-"+string(profile.ProcessScope), 1, now)
		request.Profile = profile
		first := mustAcquire(t, manager, request)

		moved := request
		moved.TenantID = mustID(t, identity.Tenant, "tenant-other")
		moved.PlacementGeneration = 2
		if placement, err := manager.Acquire(context.Background(), moved); !errors.Is(err, ErrPlacementConflict) {
			t.Fatalf("%s: Acquire(newer generation, other tenant) = %#v, %v; want ErrPlacementConflict", profile.ProcessScope, placement, err)
		}
		replayed, err := manager.Acquire(context.Background(), request)
		if err != nil || !replayed.Replayed || replayed.ShardID != first.ShardID {
			t.Fatalf("%s: replay after refused move = %#v, %v; want the original placement", profile.ProcessScope, replayed, err)
		}

		if err := manager.Release(context.Background(), ReleaseRequest{SessionID: request.SessionID, PlacementGeneration: 1}); err != nil {
			t.Fatalf("%s: Release() error = %v", profile.ProcessScope, err)
		}
		if _, err := manager.Acquire(context.Background(), moved); !errors.Is(err, ErrPlacementConflict) {
			t.Fatalf("%s: Acquire(other tenant after release) error = %v, want ErrPlacementConflict", profile.ProcessScope, err)
		}
		request.PlacementGeneration = 2
		if _, err := manager.Acquire(context.Background(), request); err != nil {
			t.Fatalf("%s: Acquire(newer generation, same tenant) error = %v", profile.ProcessScope, err)
		}
	}
}
