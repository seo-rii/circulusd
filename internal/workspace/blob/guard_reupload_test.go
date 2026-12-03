package blob

import (
	"context"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/objectstore"
)

// Uploading bytes that already exist as an unreferenced candidate must make
// them live again. Otherwise the sweep that follows a successful Upload can
// claim the object before the uploader protects it.
func TestUploadOfCandidateBlobReturnsItToLive(t *testing.T) {
	ctx := context.Background()
	objects, err := objectstore.NewFileStore(t.TempDir(), objectstore.FileStoreOptions{})
	if err != nil {
		t.Fatalf("NewFileStore() error = %v", err)
	}
	defer objects.Close()
	guards := NewGuardTable(time.Hour)
	store, err := NewContentStore(objects, guards)
	if err != nil {
		t.Fatalf("NewContentStore() error = %v", err)
	}
	tenant, err := identity.Parse(identity.Tenant, "tenant_AAAAAAAAAAAAAAAAAAAAAAAAAA")
	if err != nil {
		t.Fatalf("identity.Parse() error = %v", err)
	}
	start := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	data := []byte("bytes that were unreferenced for a while")

	reference, err := store.Upload(ctx, tenant, data, start)
	if err != nil {
		t.Fatalf("Upload(first) error = %v", err)
	}
	key := Key{TenantID: tenant.String(), Digest: reference.Digest}
	if _, err := guards.Sweep(1, true, nil, start.Add(time.Minute)); err != nil {
		t.Fatalf("Sweep(epoch 1) error = %v", err)
	}
	candidate := guards.Snapshot(key)
	if candidate.State != Candidate {
		t.Fatalf("state after the first sweep = %q, want candidate", candidate.State)
	}

	later := start.Add(2 * time.Hour)
	if _, err := store.Upload(ctx, tenant, data, later); err != nil {
		t.Fatalf("Upload(same bytes again) error = %v", err)
	}
	revived := guards.Snapshot(key)
	if revived.State != Live || revived.Generation <= candidate.Generation || revived.Incarnation != candidate.Incarnation ||
		revived.CandidateEpoch != 0 || !revived.CandidateSince.IsZero() {
		t.Fatalf("guard after the second upload = %+v, want live with a new generation and the same incarnation", revived)
	}

	// The grace period since the first sweep has passed, yet the object was
	// just uploaded again: this sweep may only make it a candidate anew.
	deletions, err := guards.Sweep(2, true, nil, later.Add(time.Second))
	if err != nil || len(deletions) != 0 {
		t.Fatalf("Sweep(epoch 2) = %v, %v; want no deletion", deletions, err)
	}
	if _, err := store.Protect(ctx, tenant, reference, "permit-after-reupload"); err != nil {
		t.Fatalf("Protect(after the second upload) error = %v", err)
	}
	if state := guards.Snapshot(key).State; state != Live {
		t.Fatalf("state after Protect = %q, want live", state)
	}
}
