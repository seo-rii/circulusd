package agent

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func managerLedgerSizes(manager *Manager) (retrySlots, releaseCleanups, pendingStops int) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return len(manager.retryShardIDs), len(manager.releaseCleanups), len(manager.pendingStops)
}

func waitForManagerLedger(t *testing.T, manager *Manager, label string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		retrySlots, releaseCleanups, pendingStops := managerLedgerSizes(manager)
		if retrySlots == 0 && releaseCleanups == 0 && pendingStops == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: retry slots = %d, release cleanups = %d, pending stops = %d; want all zero", label, retrySlots, releaseCleanups, pendingStops)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestManagerForgetsCleanupRecordsOfFinishedSessions(t *testing.T) {
	t.Parallel()
	const sessions = 20
	now := time.Unix(2_000_011_300, 0).UTC()

	t.Run("released session shards", func(t *testing.T) {
		manager := mustManager(t, &fakeLauncher{}, lifecycleLimits())
		for index := 0; index < sessions; index++ {
			request := dedicatedRequest(t, fmt.Sprintf("ledger-released-%d", index), now)
			mustAcquire(t, manager, request)
			if err := manager.Release(context.Background(), ReleaseRequest{SessionID: request.SessionID, PlacementGeneration: 1}); err != nil {
				t.Fatalf("Release() error = %v", err)
			}
		}
		waitForManagerLedger(t, manager, "after released session-scope shards stopped")
	})

	t.Run("failed launches", func(t *testing.T) {
		launcher := &fakeLauncher{}
		manager := mustManager(t, launcher, lifecycleLimits())
		for index := 0; index < sessions; index++ {
			launcher.mu.Lock()
			launcher.failNext = true
			launcher.mu.Unlock()
			request := dedicatedRequest(t, fmt.Sprintf("ledger-failed-%d", index), now)
			if _, err := manager.Acquire(context.Background(), request); !errors.Is(err, errLaunch) {
				t.Fatalf("Acquire() error = %v, want the launch error", err)
			}
			if err := manager.Release(context.Background(), ReleaseRequest{SessionID: request.SessionID, PlacementGeneration: 1}); err != nil {
				t.Fatalf("Release(failed launch) error = %v", err)
			}
		}
		waitForManagerLedger(t, manager, "after released failed launches")
	})

	t.Run("lost shards", func(t *testing.T) {
		launcher := &fakeLauncher{}
		manager := mustManager(t, exitedBeforePlacementLauncher{inner: launcher}, lifecycleLimits())
		for index := 0; index < sessions; index++ {
			request := dedicatedRequest(t, fmt.Sprintf("ledger-lost-%d", index), now)
			if _, err := manager.Acquire(context.Background(), request); !errors.Is(err, ErrShardLost) {
				t.Fatalf("Acquire() error = %v, want ErrShardLost", err)
			}
			waitForFakeStops(t, launcher, index+1)
			if err := manager.Release(context.Background(), ReleaseRequest{SessionID: request.SessionID, PlacementGeneration: 1}); err != nil {
				t.Fatalf("Release(lost launch) error = %v", err)
			}
		}
		waitForManagerLedger(t, manager, "after released lost launches")
	})

	t.Run("force-recycled shard", func(t *testing.T) {
		launcher := &fakeLauncher{}
		manager := mustManager(t, launcher, lifecycleLimits())
		requests := make([]PlacementRequest, 0, 3)
		for index := 0; index < 3; index++ {
			request := baseRequest(t, "tenant-ledger", fmt.Sprintf("ledger-recycled-%d", index), 1, now)
			mustAcquire(t, manager, request)
			requests = append(requests, request)
		}
		launcher.startedProcesses()[0].exit()
		waitForFakeStops(t, launcher, 1)
		for _, request := range requests {
			if err := manager.Release(context.Background(), ReleaseRequest{SessionID: request.SessionID, PlacementGeneration: 1}); err != nil {
				t.Fatalf("Release(lost generation) error = %v", err)
			}
		}
		waitForManagerLedger(t, manager, "after the exited shard was stopped")
	})
}
