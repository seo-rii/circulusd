package auditcheckpoint

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/auth"
	"github.com/hancomac/circulusd/internal/authstate"
)

func signed(t *testing.T, f *fixture, claims Claims) Checkpoint {
	t.Helper()
	_, digest, err := signingPayload(claims)
	if err != nil {
		t.Fatal(err)
	}
	return Checkpoint{Claims: claims, SigningDigest: digest, Signature: ed25519.Sign(f.signer.private, digest[:])}
}

func TestTruncateRequiresVerifiedPublishedCheckpoint(t *testing.T) {
	f := newFixture(t, authstate.AtomicCredentialAudit, false)
	clock := func() time.Time { return time.Unix(2_000_000_000, 0).UTC() }
	store, err := authstate.New(authstate.Config{Source: f.config.Storage, TenantID: f.tenant, Now: clock, AuditSegmentEntries: 2})
	if err != nil {
		t.Fatal(err)
	}
	service, err := auth.NewPATService(auth.PATServiceConfig{Store: store, Now: clock, MaximumCASRetries: 8})
	if err != nil {
		t.Fatal(err)
	}
	issue := func() {
		if _, _, err := service.Issue(context.Background(), f.tenant, f.user, []string{"events:read"}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	for range 5 {
		issue()
	}
	checkpoint, err := f.publisher.Publish(context.Background())
	if err != nil || checkpoint.Claims.HeadSequence != 5 {
		t.Fatal(err)
	}

	tampered := checkpoint
	tampered.Signature = append([]byte(nil), checkpoint.Signature...)
	tampered.Signature[0] ^= 1
	relabeled := checkpoint.Claims
	relabeled.SignerInstanceID += "-other"
	issue()
	head, err := store.ReadAuditSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	unpublished := checkpoint.Claims
	unpublished.HeadSequence, unpublished.HeadDigest = head.HeadSequence, head.HeadDigest
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherConfig := f.config
	otherConfig.PublicKey = public
	otherKey, err := New(otherConfig)
	if err != nil {
		t.Fatal(err)
	}
	for name, attempt := range map[string]func() error{
		"signature": func() error { _, err := f.publisher.Truncate(context.Background(), tampered); return err },
		"identity": func() error {
			_, err := f.publisher.Truncate(context.Background(), signed(t, f, relabeled))
			return err
		},
		"unpublished": func() error {
			_, err := f.publisher.Truncate(context.Background(), signed(t, f, unpublished))
			return err
		},
		"pinned-key": func() error { _, err := otherKey.Truncate(context.Background(), checkpoint); return err },
	} {
		if err := attempt(); !errors.Is(err, ErrInvalidCheckpoint) {
			t.Fatalf("%s: unverified truncation accepted: %v", name, err)
		}
	}
	if page, err := store.ReadAudit(context.Background(), 0, 8); err != nil || page.Retained.Sequence != 0 {
		t.Fatal("failed truncation moved retention", err)
	}

	// Row 6 has since sealed rows 5-6, so the floor reaches the checkpoint's
	// own head (a floor never enters the open tail).
	floor, err := f.publisher.Truncate(context.Background(), checkpoint)
	if err != nil || floor != (authstate.AuditAnchor{Sequence: 5, Digest: checkpoint.Claims.HeadDigest}) {
		t.Fatal(floor, err)
	}
	if _, err := store.ReadAudit(context.Background(), 4, 8); !errors.Is(err, authstate.ErrAuditTruncated) {
		t.Fatal("truncated rows still served", err)
	}
	page, err := store.ReadAudit(context.Background(), 5, 8)
	if err != nil || page.Retained != floor || len(page.Entries) != 1 || page.Entries[0].Sequence != 6 || page.Entries[0].PreviousDigest != floor.Digest {
		t.Fatal("retained chain after truncation", err)
	}
	if again, err := f.publisher.Truncate(context.Background(), checkpoint); err != nil || again != floor {
		t.Fatal("truncation replay changed floor", again, err)
	}
	// Credential state is untouched and the chain keeps growing.
	issue()
	if _, err := store.ReadAuditSnapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	latest, err := f.publisher.Publish(context.Background())
	if err != nil || latest.Claims.HeadSequence != 7 {
		t.Fatal(err)
	}
	// Head 7 is the only open row: the floor stops at sealed row 6.
	if floor, err = f.publisher.Truncate(context.Background(), latest); err != nil || floor.Sequence != 6 {
		t.Fatal(floor, err)
	}
	// A checkpoint whose head is below the new floor can no longer truncate
	// or be re-verified as a retained position.
	if _, err := f.publisher.Truncate(context.Background(), checkpoint); !errors.Is(err, ErrStaleSnapshot) {
		t.Fatal("stale checkpoint accepted after truncation", err)
	}
}

// A context that ends while the durability barrier confirms a publication or
// a truncation must not report the durable result as failed: the receipt or
// retention floor is committed either way.
func TestConfirmedBarrierReturnsTheCommittedResultAfterTheContextEnds(t *testing.T) {
	f := newFixture(t, authstate.AtomicCredentialAudit, false)
	clock := func() time.Time { return time.Unix(2_000_000_000, 0).UTC() }
	store, err := authstate.New(authstate.Config{Source: f.config.Storage, TenantID: f.tenant, Now: clock, AuditSegmentEntries: 2})
	if err != nil {
		t.Fatal(err)
	}
	service, err := auth.NewPATService(auth.PATServiceConfig{Store: store, Now: clock, MaximumCASRetries: 8})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, _, err := service.Issue(context.Background(), f.tenant, f.user, []string{"events:read"}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The signer runs after the lookup transaction, so only the publication
	// barrier ends the context.
	f.signer.before = func(context.Context) { f.source.cancelBarrier = cancel }
	checkpoint, err := f.publisher.Publish(ctx)
	if err != nil || Verify(checkpoint, f.config.PublicKey) != nil {
		t.Fatalf("durable publication reported as failed: %v", err)
	}
	f.signer.before, f.source.cancelBarrier = nil, nil
	if replayed, err := f.publisher.Publish(context.Background()); err != nil || !bytes.Equal(replayed.Signature, checkpoint.Signature) {
		t.Fatal("returned checkpoint is not the durable one", err)
	}

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	f.source.cancelBarrier = cancel
	floor, err := f.publisher.Truncate(ctx, checkpoint)
	f.source.cancelBarrier = nil
	if err != nil || floor.Sequence == 0 {
		t.Fatalf("durable truncation reported as failed: %v, %v", floor, err)
	}
	if page, err := store.ReadAudit(context.Background(), floor.Sequence, 8); err != nil || page.Retained != floor {
		t.Fatal("returned floor is not the durable one", page.Retained, err)
	}
}
