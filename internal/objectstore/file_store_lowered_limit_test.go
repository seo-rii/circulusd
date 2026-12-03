package objectstore

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// An operator may lower MaximumObjectBytes on a store that already holds
// larger objects. Reads of those objects are refused, but they must remain
// deletable and replaceable, or they can never be removed.
func TestFileStoreDeletesAndReplacesObjectsAboveALoweredLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	original, err := NewFileStore(root, FileStoreOptions{})
	if err != nil {
		t.Fatalf("NewFileStore(original) error = %v", err)
	}
	large := bytes.Repeat([]byte("x"), 100)
	deleteTag, err := original.PutIfAbsent(ctx, BucketArtifacts, "tenant/large-delete", large)
	if err != nil {
		t.Fatalf("PutIfAbsent(delete) error = %v", err)
	}
	replaceTag, err := original.PutIfAbsent(ctx, BucketArtifacts, "tenant/large-replace", large)
	if err != nil {
		t.Fatalf("PutIfAbsent(replace) error = %v", err)
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}

	lowered, err := NewFileStore(root, FileStoreOptions{MaximumObjectBytes: 10})
	if err != nil {
		t.Fatalf("NewFileStore(lowered) error = %v", err)
	}
	defer lowered.Close()
	if _, err := lowered.Get(ctx, BucketArtifacts, "tenant/large-delete"); !errors.Is(err, ErrObjectTooLarge) {
		t.Fatalf("Get(above the lowered limit) error = %v, want ErrObjectTooLarge", err)
	}
	if err := lowered.DeleteIfMatch(ctx, BucketArtifacts, "tenant/large-delete", ETagFor([]byte("other"))); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("DeleteIfMatch(wrong ETag) error = %v, want ErrPreconditionFailed", err)
	}
	if err := lowered.DeleteIfMatch(ctx, BucketArtifacts, "tenant/large-delete", deleteTag); err != nil {
		t.Fatalf("DeleteIfMatch(above the lowered limit) error = %v", err)
	}
	if _, err := lowered.Get(ctx, BucketArtifacts, "tenant/large-delete"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(after delete) error = %v, want ErrNotFound", err)
	}
	small := []byte("small")
	if _, err := lowered.CompareAndSwap(ctx, BucketArtifacts, "tenant/large-replace", replaceTag, small); err != nil {
		t.Fatalf("CompareAndSwap(above the lowered limit) error = %v", err)
	}
	if object, err := lowered.Get(ctx, BucketArtifacts, "tenant/large-replace"); err != nil || !bytes.Equal(object.Data, small) {
		t.Fatalf("Get(after replace) = %q, %v", object.Data, err)
	}
}
