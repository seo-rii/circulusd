package auth

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"
)

// pausingCommitStore holds the first successful use commit until another
// request has loaded the PAT, which reproduces a request that reads the
// committed record before the committing request marks the scope recorded.
type pausingCommitStore struct {
	*testPATStore
	commitOnce sync.Once
	loadOnce   sync.Once
	committed  chan struct{}
	loaded     chan struct{}
}

func (store *pausingCommitStore) CommitPAT(ctx context.Context, id string, version uint64, next PATRecord, event PATAuditEvent) error {
	err := store.testPATStore.CommitPAT(ctx, id, version, next, event)
	if err != nil {
		return err
	}
	first := false
	store.commitOnce.Do(func() { first = true; close(store.committed) })
	if first {
		select {
		case <-store.loaded:
		case <-time.After(5 * time.Second):
		}
	}
	return nil
}

func (store *pausingCommitStore) LoadPATByDigest(ctx context.Context, digest string) (PATRecord, error) {
	record, err := store.testPATStore.LoadPATByDigest(ctx, digest)
	select {
	case <-store.committed:
		store.loadOnce.Do(func() { close(store.loaded) })
	default:
	}
	return record, err
}

func TestConcurrentUseBeforeScopeMarkRecordsOneUse(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
	plaintext, record, err := issuePAT(
		bytes.NewReader(bytes.Repeat([]byte{0x35}, TokenEntropyBytes)),
		"tenant-a", "user-a", []string{"turns:create"}, now, now.Add(time.Hour),
	)
	if err != nil {
		t.Fatalf("issuePAT() error = %v", err)
	}
	store := &pausingCommitStore{
		testPATStore: newTestPATStore(record),
		committed:    make(chan struct{}),
		loaded:       make(chan struct{}),
	}
	service, err := NewPATService(PATServiceConfig{
		Store:             store,
		Now:               func() time.Time { return now.Add(time.Second) },
		MaximumCASRetries: 4,
		UseAuditInterval:  5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewPATService() error = %v", err)
	}
	first := make(chan error, 1)
	go func() {
		_, err := service.Authenticate(context.Background(), plaintext, "turns:create")
		first <- err
	}()
	<-store.committed
	if _, err := service.Authenticate(context.Background(), plaintext, "turns:create"); err != nil {
		t.Fatalf("second Authenticate() error = %v", err)
	}
	if err := <-first; err != nil {
		t.Fatalf("first Authenticate() error = %v", err)
	}
	current, err := store.LoadPATByID(context.Background(), record.ID)
	if err != nil {
		t.Fatalf("LoadPATByID() error = %v", err)
	}
	if current.UseCount != 1 || current.Version != 2 {
		t.Fatalf("UseCount/Version = %d/%d, want 1/2: a use in the same window was recorded twice", current.UseCount, current.Version)
	}
}
