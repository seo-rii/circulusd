package artifact

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// failingHeartbeatRepository fails every HeartbeatCreate after the first
// failAfter calls.
type failingHeartbeatRepository struct {
	*MemoryRepository
	calls     atomic.Int32
	failAfter int32
	err       error
}

func (repository *failingHeartbeatRepository) HeartbeatCreate(
	ctx context.Context, invocationID string, requestDigest string, generation uint64, now time.Time,
) (InvocationRecord, error) {
	if repository.calls.Add(1) > repository.failAfter {
		return InvocationRecord{}, repository.err
	}
	return repository.MemoryRepository.HeartbeatCreate(ctx, invocationID, requestDigest, generation, now)
}

// When the heartbeat of a replayed (recovering) create fails, the create
// must report that failure, not the context.Canceled its own cancellation
// produced in the blocked reconciliation.
func TestRecoveryHeartbeatFailureIsReportedAsTheCause(t *testing.T) {
	t.Parallel()
	harness := newHarness(t, []byte("recovery heartbeat"), 1<<20)
	request := harness.createRequest(invocationA)
	harness.blobs.FailAfterPut(errors.New("write response lost"))
	if _, err := harness.service.CreateFromWorkspace(context.Background(), request); err == nil {
		t.Fatal("CreateFromWorkspace(first) error = nil")
	}
	harness.blobs.FailAfterPut(nil)
	heartbeatErr := errors.New("invocation generation was fenced")
	harness.service.repository = &failingHeartbeatRepository{
		MemoryRepository: harness.repository, failAfter: 1, err: heartbeatErr,
	}
	harness.service.inflightHeartbeatInterval = 5 * time.Millisecond
	harness.service.blobs = &blockingGetBlobStore{
		MemoryBlobStore: harness.blobs, started: make(chan struct{}), release: make(chan struct{}),
	}

	_, err := harness.service.CreateFromWorkspace(context.Background(), request)
	if !errors.Is(err, heartbeatErr) || errors.Is(err, context.Canceled) {
		t.Fatalf("CreateFromWorkspace(replay) error = %v, want the heartbeat failure and not context.Canceled", err)
	}
	if !strings.Contains(err.Error(), "heartbeat") {
		t.Fatalf("CreateFromWorkspace(replay) error = %q, want it to name the heartbeat", err)
	}
}

type failingPutBlobStore struct{ *MemoryBlobStore }

func (store *failingPutBlobStore) PutIfAbsent(context.Context, BlobPut) error {
	return errors.New("put failed before storing")
}

type blockingWorkspaceReader struct{ *fakeWorkspaceReader }

func (reader *blockingWorkspaceReader) ReadFile(ctx context.Context, _ WorkspaceReadRequest) (WorkspaceFile, error) {
	<-ctx.Done()
	return WorkspaceFile{}, ctx.Err()
}

// When the replay finds no blob it re-reads the workspace. A heartbeat
// failure during that read must not be reported as an invalid workspace
// source.
func TestRecoveryHeartbeatFailureDuringWorkspaceReadIsReportedAsTheCause(t *testing.T) {
	t.Parallel()
	harness := newHarness(t, []byte("recovery heartbeat"), 1<<20)
	request := harness.createRequest(invocationA)
	harness.service.blobs = &failingPutBlobStore{MemoryBlobStore: harness.blobs}
	if _, err := harness.service.CreateFromWorkspace(context.Background(), request); err == nil {
		t.Fatal("CreateFromWorkspace(first) error = nil")
	}
	harness.service.blobs = harness.blobs
	heartbeatErr := errors.New("invocation generation was fenced")
	harness.service.repository = &failingHeartbeatRepository{
		MemoryRepository: harness.repository, failAfter: 1, err: heartbeatErr,
	}
	harness.service.inflightHeartbeatInterval = 5 * time.Millisecond
	harness.service.workspace = &blockingWorkspaceReader{fakeWorkspaceReader: harness.source}

	_, err := harness.service.CreateFromWorkspace(context.Background(), request)
	if !errors.Is(err, heartbeatErr) || errors.Is(err, context.Canceled) || errors.Is(err, ErrInvalidWorkspaceSource) {
		t.Fatalf("CreateFromWorkspace(replay) error = %v, want the heartbeat failure", err)
	}
}
