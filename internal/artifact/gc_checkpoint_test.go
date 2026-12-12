package artifact

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestGCFairnessDiscoveryTurnIsCommittedUnderTheLease(t *testing.T) {
	f := fairGCSetup(t, 1, 1)
	for i, wantDiscovery := range []bool{true, false, true} {
		_, err := f.collect(t, f.service(t))
		if err != nil && !errors.Is(err, fairGCDeleteBlocked) {
			t.Fatal(err)
		}
		lease, acquired, err := f.r.AcquireGC(context.Background(), f.h.currentTime(), time.Minute)
		if err != nil || !acquired || lease.Checkpoint.DiscoverNext != wantDiscovery {
			t.Fatalf("step %d DiscoverNext=%t want=%t acquired=%t err=%v", i, lease.Checkpoint.DiscoverNext, wantDiscovery, acquired, err)
		}
		if err := f.r.ReleaseGC(context.Background(), lease, lease.Checkpoint); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.b.lists) != 1 || len(f.b.deletes) != 2 {
		t.Fatalf("unexpected work: lists=%d deletes=%d", len(f.b.lists), len(f.b.deletes))
	}
}

func TestGCFairnessStaleLeaseCannotOverwriteTheDiscoveryTurn(t *testing.T) {
	r := NewMemoryRepository(nil)
	first, acquired, err := r.AcquireGC(context.Background(), baseTime, time.Minute)
	if err != nil || !acquired {
		t.Fatal(err)
	}
	second, acquired, err := r.AcquireGC(context.Background(), baseTime.Add(2*time.Minute), time.Minute)
	if err != nil || !acquired {
		t.Fatal(err)
	}
	next := second.Checkpoint
	next.DiscoverNext = true
	if err := r.ReleaseGC(context.Background(), first, first.Checkpoint); !errors.Is(err, ErrRepositoryConflict) {
		t.Fatalf("stale release: %v", err)
	}
	if err := r.ReleaseGC(context.Background(), second, next); err != nil {
		t.Fatal(err)
	}
	current, acquired, err := r.AcquireGC(context.Background(), baseTime.Add(2*time.Minute), time.Minute)
	if err != nil || !acquired || !current.Checkpoint.DiscoverNext {
		t.Fatalf("discovery turn overwritten: %+v %t %v", current.Checkpoint, acquired, err)
	}
	if err := r.ReleaseGC(context.Background(), current, current.Checkpoint); err != nil {
		t.Fatal(err)
	}
}
