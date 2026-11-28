package authstate

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/auth"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/celld"
	"github.com/hancomac/circulusd/internal/dependency"
	proof "github.com/hancomac/circulusd/internal/dependency/contracttest"
)

// readAll walks the retained chain page by page from the retention floor and
// checks every hash link, as an exporter or checkpoint verifier would.
func readAll(t *testing.T, store *PATStore) []AuditEntry {
	t.Helper()
	first, err := store.ReadAuditSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	after, previous := first.Retained.Sequence, first.Retained.Digest
	var all []AuditEntry
	for {
		page, err := store.ReadAudit(context.Background(), after, 1024)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range page.Entries {
			if entry.Sequence != after+1 || entry.PreviousDigest != previous {
				t.Fatalf("broken chain at %d", entry.Sequence)
			}
			after, previous = entry.Sequence, entry.Digest
			all = append(all, entry)
		}
		if after == page.HeadSequence {
			if previous != page.HeadDigest {
				t.Fatal("chain does not end at head")
			}
			return all
		}
		if len(page.Entries) == 0 {
			t.Fatal("empty page before head")
		}
	}
}

func stateSize(t *testing.T, f *fixture) int {
	t.Helper()
	frame, err := f.source.read(f.store.objectID)
	if err != nil {
		t.Fatal(err)
	}
	return len(frame.State)
}

// Review B-6: one audit row per authentication used to accumulate in the
// credential object until ErrCapacity refused authentication, issue AND
// revocation. Rows are now sealed into immutable segment receipts.
func TestCredentialAuditSealsSegmentsAndRevocationStaysAvailable(t *testing.T) {
	f := newFixture(t, 4)
	token, record, err := f.service.Issue(context.Background(), f.tenant, f.user, []string{"turns:create"}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sizes := map[int]int{}
	for use := 1; use <= 60; use++ {
		f.now.Add(int64(auth.DefaultPATUseAuditInterval))
		if _, err := f.service.Authenticate(context.Background(), token, "turns:create"); err != nil {
			t.Fatalf("use %d: %v", use, err)
		}
		sizes[use] = stateSize(t, f)
	}
	if sizes[60] > sizes[4]+2048 || f.source.receiptWrites.Load() != 15 {
		t.Fatalf("credential state grew with use: %d -> %d bytes, %d segments", sizes[4], sizes[60], f.source.receiptWrites.Load())
	}
	if _, err := f.service.Revoke(context.Background(), record.ID); err != nil {
		t.Fatal("revocation refused after many uses", err)
	}
	entries := readAll(t, f.store)
	if len(entries) != 62 || entries[0].Event.Kind != auth.PATAuditIssued || entries[61].Event.Kind != auth.PATAuditRevoked {
		t.Fatalf("retained chain has %d rows", len(entries))
	}
	for i, entry := range entries {
		if entry.CredentialVersion != uint64(i+1) {
			t.Fatal("credential version gap")
		}
	}
	// A cold reopen with a different configured segment size keeps the
	// persisted segmentation.
	source := &fileSource{ProductionProofs: f.source.ProductionProofs, directory: f.source.directory}
	reopened, err := New(Config{Source: proof.Verify[Source](t, source.ProductionProofs, source, []dependency.AtomicGroup{AtomicCredentialAudit}), TenantID: f.tenant, Now: f.clock, AuditSegmentEntries: 7})
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, reopened); len(got) != 62 || got[61].Digest != entries[61].Digest {
		t.Fatal("reopen changed sealed chain")
	}
}

func TestSealedSegmentTamperingFailsClosed(t *testing.T) {
	for _, mode := range []string{"entry", "digest", "missing", "relabel"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, 2)
			token, _ := issue(t, f)
			for range 3 {
				f.now.Add(int64(auth.DefaultPATUseAuditInterval))
				if _, err := f.service.Authenticate(context.Background(), token, "turns:create"); err != nil {
					t.Fatal(err)
				}
			}
			frame, err := f.source.read(f.store.objectID)
			if err != nil {
				t.Fatal(err)
			}
			receipt := frame.Receipts[segmentID(0)]
			switch mode {
			case "entry", "relabel":
				value, err := canonical.Decode(receipt.Response, segmentOptions())
				if err != nil {
					t.Fatal(err)
				}
				m := value.(canonical.Map)
				if mode == "entry" {
					m["entries"].(canonical.Array)[1].(canonical.Map)["event"].(canonical.Map)["scope"] = "events:read"
				} else {
					m["segment"] = int64(1)
				}
				receipt.Response, _ = canonical.Encode(m, segmentOptions())
				frame.Receipts[segmentID(0)] = celld.StoredReceipt{CommandDigest: celld.Digest(sha256.Sum256(receipt.Response)), Response: receipt.Response}
			case "digest":
				receipt.CommandDigest[0] ^= 1
				frame.Receipts[segmentID(0)] = receipt
			case "missing":
				delete(frame.Receipts, segmentID(0))
			}
			if err := f.source.persist(f.store.objectID, frame); err != nil {
				t.Fatal(err)
			}
			if page, err := f.store.ReadAudit(context.Background(), 0, 8); !errors.Is(err, ErrCorruptState) || len(page.Entries) != 0 {
				t.Fatal("tampered sealed segment served", err)
			}
			// The open tail and current records do not depend on old segments.
			if _, err := f.store.ReadAudit(context.Background(), 4, 8); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Review B-6: Revoke required the version that every use changes and had no
// retry, so a PAT in use could not be revoked reliably.
func TestRevocationWinsAgainstContinuousUse(t *testing.T) {
	f := newFixture(t, 0)
	token, record := issue(t, f)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return time.Unix(0, f.now.Add(int64(time.Millisecond))).UTC()
	}
	store, err := New(Config{Source: f.store.binding, TenantID: f.tenant, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	service, err := auth.NewPATService(auth.PATServiceConfig{Store: store, Now: clock, MaximumCASRetries: 64, UseAuditInterval: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _ = service.Authenticate(context.Background(), token, "turns:create")
			}
		}()
	}
	for {
		current, err := store.LoadPATByID(context.Background(), record.ID)
		if err != nil {
			t.Fatal(err)
		}
		if current.UseCount >= 10 {
			break
		}
	}
	revoked, err := service.Revoke(context.Background(), record.ID)
	close(stop)
	wg.Wait()
	if err != nil || revoked.RevokedAt == nil {
		t.Fatal("revocation lost against concurrent use", err)
	}
	if _, err := service.Authenticate(context.Background(), token, "turns:create"); !errors.Is(err, auth.ErrCredentialRevoked) {
		t.Fatal(err)
	}
	if replay, err := service.Revoke(context.Background(), record.ID); err != nil || !replay.RevokedAt.Equal(*revoked.RevokedAt) || replay.Version != revoked.Version {
		t.Fatal("revocation replay changed record", err)
	}
}

// Record creation leaves a reserve so that use and revocation of every
// existing record still fit when creation is refused for capacity.
func TestGrowthReserveKeepsUseAndRevocationAvailable(t *testing.T) {
	f := newFixture(t, 0)
	bound := limits{records: maximumRecords, segmentEntries: 4, stateBytes: 0}
	bound.stateBytes = growthReserve(bound, 1) + 8192
	store, err := New(Config{Source: f.store.binding, TenantID: f.tenant, Now: f.clock, AuditSegmentEntries: 4, MaximumStateBytes: bound.stateBytes})
	if err != nil {
		t.Fatal(err)
	}
	service := newService(t, store, f.clock)
	var tokens []string
	var records []auth.PATRecord
	for {
		token, record, err := service.Issue(context.Background(), f.tenant, f.user, []string{"events:read", "turns:create"}, time.Hour)
		if errors.Is(err, ErrCapacity) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		tokens, records = append(tokens, token), append(records, record)
	}
	if len(records) < 2 {
		t.Fatalf("only %d records fit", len(records))
	}
	for round := range 3 {
		f.now.Add(int64(auth.DefaultPATUseAuditInterval))
		for i, token := range tokens {
			if _, err := service.Authenticate(context.Background(), token, "turns:create"); err != nil {
				t.Fatalf("round %d use %d refused near capacity: %v", round, i, err)
			}
		}
	}
	for _, record := range records {
		if _, err := service.Revoke(context.Background(), record.ID); err != nil {
			t.Fatal("revocation refused near capacity", err)
		}
	}
	if _, err := New(Config{Source: f.store.binding, TenantID: f.tenant, Now: f.clock, AuditSegmentEntries: 4, MaximumStateBytes: growthReserve(bound, 1)}); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatal("state bound without room for one record accepted", err)
	}
}

func TestAuditAnchorsAndCheckpointRetention(t *testing.T) {
	f := newFixture(t, 2)
	token, _ := issue(t, f)
	for range 5 {
		f.now.Add(int64(auth.DefaultPATUseAuditInterval))
		if _, err := f.service.Authenticate(context.Background(), token, "turns:create"); err != nil {
			t.Fatal(err)
		}
	}
	entries := readAll(t, f.store)
	if len(entries) != 6 {
		t.Fatal(len(entries))
	}
	run := func(callback func(celld.Transaction) error) error {
		_, err := f.source.Transaction(context.Background(), f.store.objectID, callback)
		return err
	}
	verify := func(anchor AuditAnchor) error {
		return run(func(tx celld.Transaction) error { return VerifyAuditAnchor(tx, f.store.objectID, f.tenant, anchor) })
	}
	// Every retained position verifies, sealed or open, while the head moves.
	for _, entry := range entries {
		if err := verify(AuditAnchor{entry.Sequence, entry.Digest}); err != nil {
			t.Fatalf("anchor %d: %v", entry.Sequence, err)
		}
	}
	if err := verify(AuditAnchor{3, entries[3].Digest}); !errors.Is(err, ErrAuditAnchorMismatch) {
		t.Fatal("wrong digest accepted", err)
	}
	if err := verify(AuditAnchor{7, entries[5].Digest}); !errors.Is(err, ErrAuditAnchorMismatch) {
		t.Fatal("future anchor accepted", err)
	}
	advance := func(anchor AuditAnchor) (AuditAnchor, error) {
		var floor AuditAnchor
		err := run(func(tx celld.Transaction) error {
			var err error
			floor, err = AdvanceAuditRetention(tx, f.store.objectID, f.tenant, anchor)
			return err
		})
		return floor, err
	}
	if _, err := advance(AuditAnchor{3, entries[3].Digest}); !errors.Is(err, ErrAuditAnchorMismatch) {
		t.Fatal("unverified anchor truncated", err)
	}
	// Six rows with segment size two are all sealed; the floor may be any
	// verified position at or below the last sealed row.
	floor, err := advance(AuditAnchor{3, entries[2].Digest})
	if err != nil || floor.Sequence != 3 || floor.Digest != entries[2].Digest {
		t.Fatal(floor, err)
	}
	if again, err := advance(AuditAnchor{1, entries[0].Digest}); !errors.Is(err, ErrAuditTruncated) || again.Sequence != 0 {
		t.Fatal("retention moved backwards", again, err)
	}
	if _, err := f.store.ReadAudit(context.Background(), 2, 8); !errors.Is(err, ErrAuditTruncated) {
		t.Fatal("truncated rows served", err)
	}
	if got := readAll(t, f.store); len(got) != 3 || got[0].Sequence != 4 {
		t.Fatal("retained chain after truncation", len(got))
	}
	f.now.Add(int64(auth.DefaultPATUseAuditInterval))
	if _, err := f.service.Authenticate(context.Background(), token, "turns:create"); err != nil {
		t.Fatal(err)
	}
	head, err := f.store.ReadAuditSnapshot(context.Background())
	if err != nil || head.HeadSequence != 7 {
		t.Fatal(head, err)
	}
	floor, err = advance(AuditAnchor{head.HeadSequence, head.HeadDigest})
	if err != nil || floor.Sequence != 6 || floor.Digest != entries[5].Digest {
		t.Fatal("retention entered the open tail", floor, err)
	}
	for _, object := range []string{"auth:other", "workspace:" + f.tenant} {
		if err := run(func(tx celld.Transaction) error {
			return VerifyAuditAnchor(tx, object, f.tenant, AuditAnchor{Digest: zeroDigest})
		}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatal("foreign object accepted", err)
		}
	}
}

// Review B-6: failed logins for missing usernames wrote rows into the account
// object, so unauthenticated traffic could exhaust it and block every login.
func TestUnknownUsernameLoginsAreBoundedOutsideAccountChain(t *testing.T) {
	f := newAccountFixture(t, 0, false)
	for i := range 80 {
		f.now.Add(int64(time.Millisecond))
		result, err := f.authenticator.Authenticate(context.Background(), "nobody-"+strings.Repeat("x", i%5), "whatever-password")
		if err != nil || result.Status != auth.LoginInvalidCredentials {
			t.Fatal(result, err)
		}
	}
	page, err := f.store.ReadAudit(context.Background(), 0, 1024)
	if err != nil || page.HeadSequence != 1 {
		t.Fatal("unknown logins entered the account chain", page.HeadSequence, err)
	}
	summary, err := f.store.ReadUnknownLogins(context.Background())
	if err != nil || summary.Total != 80 || len(summary.Recent) != unknownLoginRingEntries || !summary.LastAt.Equal(f.clock()) ||
		summary.Recent[len(summary.Recent)-1].Username != "nobody-xxxx" || summary.ObjectID == f.store.objectID {
		t.Fatal("bounded unknown-login record", summary.Total, len(summary.Recent), err)
	}
	frame, err := f.source.read(f.store.unknownObjectID)
	if err != nil || len(frame.State) > unknownLoginStateBytes {
		t.Fatal(err)
	}
	f.now.Add(int64(time.Second))
	if result, err := f.authenticator.Authenticate(context.Background(), "alice", f.password); err != nil || result.Status != auth.LoginAuthenticated {
		t.Fatal("real login blocked by unauthenticated traffic", err)
	}
}

func TestAccountAuditSealsSegmentsAcrossLogins(t *testing.T) {
	f := newAccountFixture(t, 2, false)
	for range 7 {
		f.now.Add(int64(time.Second))
		if result, err := f.authenticator.Authenticate(context.Background(), "alice", f.password); err != nil || result.Status != auth.LoginAuthenticated {
			t.Fatal(result, err)
		}
	}
	f.now.Add(int64(time.Second))
	if _, err := f.authenticator.Authenticate(context.Background(), "alice", "wrong-password"); err != nil {
		t.Fatal(err)
	}
	if f.source.receiptWrites.Load() != 4 {
		t.Fatal("account rows were not sealed", f.source.receiptWrites.Load())
	}
	var all []AccountAuditEntry
	previous := zeroDigest
	for after := uint64(0); after < 9; {
		page, err := f.store.ReadAudit(context.Background(), after, 1024)
		if err != nil || len(page.Entries) == 0 {
			t.Fatal(err)
		}
		for _, entry := range page.Entries {
			if entry.PreviousDigest != previous || entry.Sequence != after+1 {
				t.Fatal("broken account chain")
			}
			previous, after = entry.Digest, entry.Sequence
		}
		all = append(all, page.Entries...)
	}
	if len(all) != 9 || all[0].Kind != "created" || all[8].Event.Status != auth.LoginInvalidCredentials {
		t.Fatal(len(all))
	}
	current, err := f.store.LoadAccount(context.Background(), "alice")
	if err != nil || current.Version != 9 || current.FailedAttempts != 1 {
		t.Fatal(current.Version, err)
	}
}
