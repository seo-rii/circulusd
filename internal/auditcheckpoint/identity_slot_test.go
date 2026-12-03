package auditcheckpoint

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/hancomac/circulusd/internal/authstate"
)

// Review 2026-12-02, P-11: checkpoint receipts were keyed by head sequence
// only, so after a signer key rotation (or a source or signer upgrade) an idle
// chain, whose head had not moved, could not be checkpointed again.
func TestRotatedSignerCheckpointsAnUnchangedHead(t *testing.T) {
	f := newFixture(t, authstate.AtomicCredentialAudit, true)
	original, err := f.publisher.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldPublisher := f.publisher
	f.signer.private, f.signer.keyID = private, "audit-key-v2"
	f.config.KeyID, f.config.PublicKey = "audit-key-v2", public
	rotated, err := New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := rotated.Publish(context.Background())
	if err != nil || Verify(checkpoint, public) != nil || checkpoint.Claims.HeadSequence != original.Claims.HeadSequence ||
		checkpoint.Claims.SignerKeyID != "audit-key-v2" {
		t.Fatalf("rotated Publish() at an unchanged head: %v", err)
	}
	frame := f.frame(t)
	if len(frame.Receipts) != 2 || !bytes.Equal(frame.Receipts[receiptID(1)].Response, mustEncode(t, original)) {
		t.Fatal("first receipt changed")
	}
	// Both are replayed without signing again, and each identity can
	// truncate with its own checkpoint.
	calls := f.signer.calls.Load()
	if again, err := rotated.Publish(context.Background()); err != nil || !bytes.Equal(again.Signature, checkpoint.Signature) {
		t.Fatal("rotated replay", err)
	}
	if again, err := oldPublisher.Publish(context.Background()); err != nil || !bytes.Equal(again.Signature, original.Signature) {
		t.Fatal("original replay", err)
	}
	if f.signer.calls.Load() != calls {
		t.Fatal("replay signed again")
	}
	if _, err := rotated.Truncate(context.Background(), checkpoint); err != nil {
		t.Fatal("rotated checkpoint cannot truncate", err)
	}
	if _, err := oldPublisher.Truncate(context.Background(), original); err != nil {
		t.Fatal("original checkpoint cannot truncate", err)
	}
}

func mustEncode(t *testing.T, checkpoint Checkpoint) []byte {
	t.Helper()
	encoded, err := Encode(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
