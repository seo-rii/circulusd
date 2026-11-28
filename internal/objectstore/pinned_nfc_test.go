package objectstore

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestStoreKeysUsePinnedNFC(t *testing.T) {
	t.Parallel()

	store, err := NewFileStore(t.TempDir(), FileStoreOptions{MaximumObjectBytes: 16})
	if err != nil {
		t.Fatalf("NewFileStore() error = %v", err)
	}
	ctx := context.Background()
	for name, key := range map[string]string{
		"decomposed":                    "é",
		"decomposed 31 combining marks": "a" + strings.Repeat("́", 31),
		// NFC, but x/text NFC inserts U+034F and canonical encoding rejects it.
		"NFC 31 combining marks": "á" + strings.Repeat("́", 30),
	} {
		if _, err := store.PutIfAbsent(ctx, BucketArtifacts, key, []byte("x")); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("FileStore.PutIfAbsent(%s) error = %v, want ErrInvalidKey", name, err)
		}
		if err := (&S3Store{}).validate(ctx, BucketCelldState, key); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("S3Store.validate(%s) error = %v, want ErrInvalidKey", name, err)
		}
	}
	key := "café" + strings.Repeat("́", 29)
	if _, err := store.PutIfAbsent(ctx, BucketArtifacts, key, []byte("x")); err != nil {
		t.Errorf("FileStore.PutIfAbsent(NFC) error = %v", err)
	}
	if err := (&S3Store{}).validate(ctx, BucketCelldState, key); err != nil {
		t.Errorf("S3Store.validate(NFC) error = %v", err)
	}
}
