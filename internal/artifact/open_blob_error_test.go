package artifact

import (
	"context"
	"errors"
	"testing"
)

type failingGetBlobStore struct {
	*MemoryBlobStore
	err error
}

func (store *failingGetBlobStore) Get(context.Context, string) (BlobObject, error) {
	return BlobObject{}, store.err
}

// Only a missing or mismatching object is storage corruption. A canceled
// request or an unreachable blob store must be reported as what it is, so a
// caller retries instead of treating the artifact as lost.
func TestOpenReportsTransientBlobErrorsAsThemselves(t *testing.T) {
	t.Parallel()
	harness := newHarness(t, []byte("artifact bytes"), 1<<20)
	created, err := harness.service.CreateFromWorkspace(context.Background(), harness.createRequest(invocationA))
	if err != nil {
		t.Fatalf("CreateFromWorkspace() error = %v", err)
	}
	unreachable := errors.New("blob store connection refused")
	for _, test := range []struct {
		name           string
		err            error
		want           error
		wantCorruption bool
	}{
		{name: "unreachable", err: unreachable, want: unreachable},
		{name: "canceled", err: context.Canceled, want: context.Canceled},
		{name: "missing", err: ErrBlobNotFound, want: ErrStorageCorruption, wantCorruption: true},
	} {
		harness.service.blobs = &failingGetBlobStore{MemoryBlobStore: harness.blobs, err: test.err}
		_, err := harness.service.Open(context.Background(), OpenRequest{Access: harness.access, ArtifactID: created.ArtifactID})
		if !errors.Is(err, test.want) || errors.Is(err, ErrStorageCorruption) != test.wantCorruption {
			t.Fatalf("Open(%s) error = %v, want %v (corruption %t)", test.name, err, test.want, test.wantCorruption)
		}
	}
}
