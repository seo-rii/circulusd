package artifact

import (
	"context"
	"errors"
	"testing"
	"time"
)

// cancelingRepository cancels the caller's context while the collector is
// working, as a caller with a deadline does when the collection runs long.
type cancelingRepository struct {
	*MemoryRepository
	cancel context.CancelFunc
}

func (repository *cancelingRepository) TombstoneExpiredPage(
	ctx context.Context, lease GCLease, now time.Time, cursor string, limit int,
) (int, string, bool, error) {
	repository.cancel()
	return repository.MemoryRepository.TombstoneExpiredPage(ctx, lease, now, cursor, limit)
}

func TestCollectGarbageReleasesItsLeaseAfterTheCallerCancels(t *testing.T) {
	t.Parallel()
	harness := newHarness(t, []byte("gc lease"), 1<<20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	harness.service.repository = &cancelingRepository{MemoryRepository: harness.repository, cancel: cancel}

	if _, err := harness.service.CollectGarbage(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("CollectGarbage(canceled) error = %v, want context.Canceled", err)
	}
	harness.service.repository = harness.repository
	if _, err := harness.service.CollectGarbage(context.Background()); err != nil {
		t.Fatalf("CollectGarbage(next) error = %v, want the lease to have been released", err)
	}
}
