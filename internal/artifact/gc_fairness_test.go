package artifact

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

var (
	fairGCDeleteBlocked = errors.New("persistent delete failure")
	fairGCListBlocked   = errors.New("object listing failure")
)

type fairGCRepository struct {
	*MemoryRepository
	pendingRows int
}

func (r *fairGCRepository) PendingSweepsPage(ctx context.Context, lease GCLease, cursor string, limit int) ([]SweepClaim, string, bool, error) {
	claims, next, done, err := r.MemoryRepository.PendingSweepsPage(ctx, lease, cursor, limit)
	r.pendingRows += len(claims)
	return claims, next, done, err
}

type fairGCBlobs struct {
	*MemoryBlobStore
	blocked     map[string]bool
	listBlocked bool
	listScans   int
	lists       []BlobListRequest
	deletes     []string
}

func (b *fairGCBlobs) ListPage(ctx context.Context, request BlobListRequest) (BlobListPage, error) {
	b.lists = append(b.lists, request)
	if b.listBlocked {
		return BlobListPage{}, fairGCListBlocked
	}
	page, err := b.MemoryBlobStore.ListPage(ctx, request)
	if err == nil {
		b.listScans += b.MemoryBlobStore.LastListScanCount()
	}
	return page, err
}

func (b *fairGCBlobs) DeleteIfVersion(ctx context.Context, key, version string) error {
	b.deletes = append(b.deletes, key)
	if b.blocked[key] {
		return fairGCDeleteBlocked
	}
	return b.MemoryBlobStore.DeleteIfVersion(ctx, key, version)
}

type fairGCFixture struct {
	h     *testHarness
	r     *fairGCRepository
	b     *fairGCBlobs
	batch int
}

func fairGCSetup(t *testing.T, batch, pending int) *fairGCFixture {
	t.Helper()
	h := newHarness(t, []byte("private draft artifact"), 1<<20)
	f := &fairGCFixture{
		h:     h,
		r:     &fairGCRepository{MemoryRepository: h.repository},
		b:     &fairGCBlobs{MemoryBlobStore: h.blobs, blocked: map[string]bool{}},
		batch: batch,
	}
	lease, acquired, err := f.r.AcquireGC(context.Background(), h.currentTime(), time.Minute)
	if err != nil || !acquired {
		t.Fatalf("seed lease: acquired=%t err=%v", acquired, err)
	}
	for i := 0; i < pending; i++ {
		key := fmt.Sprintf("draft-blocked-%04d", i)
		f.put(t, key)
		f.b.blocked[key] = true
		head, err := f.b.Head(context.Background(), key)
		if err != nil {
			t.Fatal(err)
		}
		if _, claimed, err := f.r.ClaimSweepLeased(context.Background(), lease, key, head.Version, h.currentTime().Add(-time.Hour)); err != nil || !claimed {
			t.Fatalf("seed claim: claimed=%t err=%v", claimed, err)
		}
	}
	if err := f.r.ReleaseGC(context.Background(), lease, lease.Checkpoint); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fairGCFixture) put(t *testing.T, key string) {
	t.Helper()
	data := []byte("old orphan " + key)
	if err := f.b.PutIfAbsent(context.Background(), BlobPut{Key: key, Data: data, Digest: digestBytes(data), CreatedAt: f.h.currentTime().Add(-2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
}

func (f *fairGCFixture) service(t *testing.T) *Service {
	t.Helper()
	s, err := NewService(Config{
		Workspace: f.h.source, Authorizer: f.h.authorizer,
		Repository: f.r, Blobs: f.b, Now: f.h.currentTime,
		MaximumArtifactBytes: 1 << 20,
		DefaultRetention:     24 * time.Hour, MaximumRetention: 30 * 24 * time.Hour,
		GCGrace: time.Hour, InflightTimeout: 2 * time.Hour, GCBatchSize: f.batch,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *fairGCFixture) collect(t *testing.T, s *Service) (GCResult, error) {
	t.Helper()
	pending, rows, deletes, lists := f.r.pendingRows, f.b.listScans, len(f.b.deletes), len(f.b.lists)
	result, err := s.CollectGarbage(context.Background())
	used := f.r.pendingRows - pending + f.b.listScans - rows
	if used > s.gcBatchSize || len(f.b.deletes)-deletes > s.gcBatchSize || result.DeletedObjects > s.gcBatchSize {
		t.Fatalf("work exceeded batch: rows=%d delete requests=%d result=%+v batch=%d", used, len(f.b.deletes)-deletes, result, s.gcBatchSize)
	}
	for _, request := range f.b.lists[lists:] {
		if request.Limit <= 0 || request.Limit > s.gcBatchSize-(f.r.pendingRows-pending) {
			t.Fatalf("list exceeded reserved budget: %+v pending=%d", request, f.r.pendingRows-pending)
		}
	}
	return result, err
}

func TestGCFairnessPendingFailuresDoNotStarveDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name           string
		batch, pending int
		reconstruct    bool
	}{
		{"batch1_same", 1, 1, false},
		{"batch1_reconstructed", 1, 1, true},
		{"batch2", 2, 2, false},
		{"default_same", 0, defaultGCBatchSize, false},
		{"default_reconstructed", 0, defaultGCBatchSize, true},
		{"odd_batch3_reconstructed", 3, 3, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fairGCSetup(t, tc.batch, tc.pending)
			f.put(t, "healthy-independent")
			s := f.service(t)
			for i := 0; i < 8; i++ {
				if tc.reconstruct {
					s = f.service(t)
				}
				_, err := f.collect(t, s)
				if err != nil && !errors.Is(err, fairGCDeleteBlocked) {
					t.Fatal(err)
				}
				if _, err = f.b.Head(context.Background(), "healthy-independent"); errors.Is(err, ErrBlobNotFound) {
					break
				}
			}
			if _, err := f.b.Head(context.Background(), "healthy-independent"); !errors.Is(err, ErrBlobNotFound) {
				t.Fatalf("independent orphan still exists after bounded collections: %v", err)
			}
			claims, err := f.r.PendingSweeps(context.Background())
			if err != nil || len(claims) != tc.pending {
				t.Fatalf("unresolved claims lost: count=%d want=%d err=%v", len(claims), tc.pending, err)
			}
		})
	}
}

func TestGCFairnessWithArrivalsAndCollectorReconstruction(t *testing.T) {
	f := fairGCSetup(t, 1, 3)
	f.put(t, "healthy-before-continuous-arrivals")
	for i := 0; i < 10; i++ {
		f.put(t, fmt.Sprintf("new-arrival-%04d", i))
		_, err := f.collect(t, f.service(t))
		if err != nil && !errors.Is(err, fairGCDeleteBlocked) {
			t.Fatal(err)
		}
	}
	if _, err := f.b.Head(context.Background(), "healthy-before-continuous-arrivals"); !errors.Is(err, ErrBlobNotFound) {
		t.Fatalf("snapshot target starved by arrivals: %v", err)
	}
	seen := map[string]bool{}
	for _, key := range f.b.deletes {
		seen[key] = true
	}
	for key := range f.b.blocked {
		if !seen[key] {
			t.Fatalf("pending retry starved: %s", key)
		}
	}
	if len(f.b.lists) < 4 || f.b.lists[1].Epoch == "" || f.b.lists[1].Epoch != f.b.lists[2].Epoch {
		t.Fatalf("snapshot cursor lost across reconstruction: %+v", f.b.lists)
	}
}

func TestGCFairnessDiscoveryFailureDoesNotStarvePendingRetry(t *testing.T) {
	f := fairGCSetup(t, 1, 1)
	f.b.listBlocked = true
	for i := 0; i < 5; i++ {
		_, err := f.collect(t, f.service(t))
		if err != nil && !errors.Is(err, fairGCDeleteBlocked) && !errors.Is(err, fairGCListBlocked) {
			t.Fatal(err)
		}
	}
	if len(f.b.lists) < 2 || len(f.b.deletes) < 2 {
		t.Fatalf("both discovery and retries must be attempted: lists=%d deletes=%d", len(f.b.lists), len(f.b.deletes))
	}
}

func TestGCFairnessRepairDrainsRetainedClaimsAndDiscovery(t *testing.T) {
	f := fairGCSetup(t, 1, 2)
	f.put(t, "healthy-after-repair")
	_, err := f.collect(t, f.service(t))
	if !errors.Is(err, fairGCDeleteBlocked) {
		t.Fatal(err)
	}
	clear(f.b.blocked)
	deleted := 0
	for i := 0; i < 10; i++ {
		result, err := f.collect(t, f.service(t))
		if err != nil {
			t.Fatal(err)
		}
		deleted += result.DeletedObjects
		if f.b.ObjectCount() == 0 {
			break
		}
	}
	claims, err := f.r.PendingSweeps(context.Background())
	if err != nil || deleted < 3 || len(claims) != 0 || f.b.ObjectCount() != 0 {
		t.Fatalf("repair incomplete: deleted=%d pending=%d objects=%d err=%v", deleted, len(claims), f.b.ObjectCount(), err)
	}
}

func TestGCFairnessUncertainDeleteRetainsCreateFence(t *testing.T) {
	f := fairGCSetup(t, 1, 0)
	ref, err := f.h.service.CreateFromWorkspace(context.Background(), f.h.createRequest(invocationA))
	if err != nil {
		t.Fatal(err)
	}
	if err = f.h.service.Delete(context.Background(), DeleteRequest{Access: f.h.access, ArtifactID: ref.ArtifactID}); err != nil {
		t.Fatal(err)
	}
	f.h.advance(61 * time.Minute)
	f.b.FailAfterDelete(fairGCDeleteBlocked)
	result, err := f.collect(t, f.service(t))
	if !errors.Is(err, fairGCDeleteBlocked) || result.DeletedObjects != 0 {
		t.Fatalf("uncertain delete: %+v %v", result, err)
	}
	request := f.h.createRequest("inv_YYYYYYYYYYYYYYYYYYYYYYYYYY")
	if _, err = f.h.service.CreateFromWorkspace(context.Background(), request); !errors.Is(err, ErrGCInProgress) {
		t.Fatalf("lost uncertain fence: %v", err)
	}
	// The next retry must reconcile this claim even though the blob is gone.
	claims, err := f.r.PendingSweeps(context.Background())
	if err != nil || len(claims) != 1 {
		t.Fatalf("pending=%d err=%v", len(claims), err)
	}
	f.b.FailAfterDelete(nil)
	result, err = f.collect(t, f.service(t))
	if err != nil || result.DeletedObjects != 1 || result.PurgedArtifacts != 1 {
		t.Fatalf("head reconciliation: %+v %v", result, err)
	}
	if _, err = f.h.service.CreateFromWorkspace(context.Background(), request); err != nil {
		t.Fatalf("resolved fence not released: %v", err)
	}
}

type oversizedSweepRepository struct{ *MemoryRepository }

func (r *oversizedSweepRepository) PendingSweepsPage(ctx context.Context, lease GCLease, cursor string, limit int) ([]SweepClaim, string, bool, error) {
	return r.MemoryRepository.PendingSweepsPage(ctx, lease, cursor, limit+1)
}

func TestGCFairnessRejectsOversizedPendingPage(t *testing.T) {
	f := fairGCSetup(t, 2, 2)
	s := f.service(t)
	s.repository = &oversizedSweepRepository{f.h.repository}
	if _, err := s.CollectGarbage(context.Background()); !errors.Is(err, ErrStorageCorruption) {
		t.Fatalf("oversized pending page error = %v, want ErrStorageCorruption", err)
	}
	if len(f.b.deletes) != 0 {
		t.Fatalf("processed an oversized pending page: %v", f.b.deletes)
	}
}
