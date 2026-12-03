package authstate

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/auth"
	"github.com/hancomac/circulusd/internal/celld"
	"github.com/hancomac/circulusd/internal/dependency"
	proof "github.com/hancomac/circulusd/internal/dependency/contracttest"
	"github.com/hancomac/circulusd/internal/identity"
)

var errSnapshotConflict = errors.New("fixture snapshot conflict")

// retrySource follows the celld.Storage contract the way celldbridge does: an
// attempt whose receipt IO observes a concurrent writer is discarded and the
// callback is invoked again on a fresh snapshot. The conflict is remembered on
// the transaction, not taken from the callback's (sanitized) return value.
type retrySource struct {
	*fileSource
	mode      string
	conflicts int
}

type conflictTransaction struct {
	*fileTransaction
	conflicted *bool
}

func (tx conflictTransaction) LookupReceipt(string) (celld.StoredReceipt, bool, error) {
	*tx.conflicted = true
	return celld.StoredReceipt{}, false, errSnapshotConflict
}

func (tx conflictTransaction) WriteReceipt(string, celld.StoredReceipt) error {
	*tx.conflicted = true
	return errSnapshotConflict
}

// abortedAttempt runs callback on a snapshot whose receipt IO conflicts and
// reports whether that attempt hit the conflict. Nothing it staged commits.
func (source *retrySource) abortedAttempt(object string, callback func(celld.Transaction) error) (bool, error) {
	source.mu.Lock()
	frame, err := source.read(object)
	source.mu.Unlock()
	if err != nil {
		return false, err
	}
	conflicted := false
	err = callback(conflictTransaction{&fileTransaction{state: bytes.Clone(frame.State), receipts: frame.Receipts, staged: map[string]celld.StoredReceipt{}}, &conflicted})
	if conflicted {
		source.conflicts++
		return true, nil
	}
	return false, err
}

func (source *retrySource) Transaction(ctx context.Context, object string, callback func(celld.Transaction) error) (celld.CommitToken, error) {
	switch source.mode {
	case "retry-once":
		source.mode = ""
		if _, err := source.abortedAttempt(object, callback); err != nil {
			return celld.CommitToken{}, err
		}
	case "failed-final":
		source.mode = ""
		token, err := source.fileSource.Transaction(ctx, object, callback)
		if err != nil {
			return token, err
		}
		if conflicted, err := source.abortedAttempt(object, callback); err != nil || !conflicted {
			return celld.CommitToken{}, celld.ErrStorageContract
		}
		// A fraudulent source ignores an incomplete LAST invocation and
		// returns the earlier token. The store must reject it.
		return token, nil
	}
	return source.fileSource.Transaction(ctx, object, callback)
}

func newRetryFixture(t *testing.T) (*fixture, *retrySource) {
	t.Helper()
	p := proof.NewProductionProofs(t, []dependency.AtomicGroup{AtomicCredentialAudit})
	source := &retrySource{fileSource: &fileSource{ProductionProofs: p, directory: t.TempDir()}}
	f := &fixture{source: source.fileSource, tenant: typedID(t, identity.Tenant), user: typedID(t, identity.Subject)}
	f.now.Store(time.Unix(2_000_000_000, 123).UnixNano())
	store, err := New(Config{Source: proof.Verify[Source](t, p, source, []dependency.AtomicGroup{AtomicCredentialAudit}), TenantID: f.tenant, Now: f.clock, AuditSegmentEntries: 2})
	if err != nil {
		t.Fatal(err)
	}
	f.store, f.service = store, newService(t, store, f.clock)
	return f, source
}

// Review 2026-12-02 P-1: a callback the storage retried after a receipt
// snapshot conflict left started=2, completed=1, so the committed transaction
// was reported as unavailable: Issue failed while its PAT was durable.
func TestRetriedCallbackReportsItsCommittedTransaction(t *testing.T) {
	f, source := newRetryFixture(t)
	ctx := context.Background()
	issue(t, f) // row 1 stays in the open tail

	// Row 2 fills the segment, so this transaction seals it into a receipt.
	source.mode = "retry-once"
	token, record, err := f.service.Issue(ctx, f.tenant, f.user, []string{"events:read"}, time.Hour)
	if err != nil || source.conflicts != 1 {
		t.Fatalf("issue across a retried sealing callback: conflicts=%d err=%v", source.conflicts, err)
	}
	if principal, err := f.service.Authenticate(ctx, token, "events:read"); err != nil || principal.PATID != record.ID {
		t.Fatalf("issued PAT is not usable: %v", err)
	}
	// Row 3 (the use) is open; rows 1-2 are sealed and read through a receipt.
	source.mode = "retry-once"
	page, err := f.store.ReadAudit(ctx, 0, 8)
	if err != nil || source.conflicts != 2 || len(page.Entries) != 2 || page.HeadSequence != 3 {
		t.Fatalf("sealed segment read across a retried callback: conflicts=%d entries=%d err=%v", source.conflicts, len(page.Entries), err)
	}
}

func TestRetriedAccountCallbackReportsItsCommittedLogin(t *testing.T) {
	p := proof.NewProductionProofs(t, []dependency.AtomicGroup{AtomicAccountAudit})
	source := &retrySource{fileSource: &fileSource{ProductionProofs: p, directory: t.TempDir()}}
	f := &accountFixture{source: source.fileSource, password: "fixture-password-please-do-not-store"}
	f.now.Store(time.Unix(2_000_000_000, 123).UnixNano())
	parameters := auth.Argon2idParams{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1, SaltBytes: 16, KeyBytes: 32}
	hash, err := auth.HashPassword(f.password, parameters, bytes.NewReader(bytes.Repeat([]byte{2}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	f.account = auth.Account{TenantID: typedID(t, identity.Tenant), UserID: typedID(t, identity.Subject), Username: "alice", PasswordHash: hash, Version: 1}
	store, err := NewAccountStore(AccountConfig{Config: Config{Source: proof.Verify[Source](t, p, source, []dependency.AtomicGroup{AtomicAccountAudit}), TenantID: f.account.TenantID, Now: f.clock, AuditSegmentEntries: 2},
		LoginPolicy: auth.LoginPolicy{MaximumFailures: 2, LockoutDuration: time.Minute}, PasswordParameters: parameters})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateAccount(context.Background(), f.account); err != nil {
		t.Fatal(err)
	}
	dummy, err := auth.HashPassword("unusable-dummy-fixture-password", parameters, bytes.NewReader(bytes.Repeat([]byte{3}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorConfig{Store: store, PasswordParameters: parameters, DummyPasswordHash: dummy,
		LoginPolicy: store.policy, Now: f.clock, MaximumCASRetries: 64, MaximumParallelHashes: 2})
	if err != nil {
		t.Fatal(err)
	}
	f.now.Add(int64(time.Second))
	// LoadAccount is the next transaction; arm the retry for the commit after it.
	account, err := store.LoadAccount(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	next, status, err := auth.ApplyLoginAttempt(account, f.clock(), true, store.policy)
	if err != nil {
		t.Fatal(err)
	}
	source.mode = "retry-once"
	version := account.Version
	event := auth.LoginAuditEvent{At: f.clock(), Username: "alice", TenantID: account.TenantID, UserID: account.UserID, Status: status}
	if err := store.CommitLoginAttempt(context.Background(), "alice", &version, &next, event); err != nil || source.conflicts != 1 {
		t.Fatalf("login across a retried sealing callback: conflicts=%d err=%v", source.conflicts, err)
	}
	f.now.Add(int64(time.Second))
	if result, err := authenticator.Authenticate(context.Background(), "alice", f.password); err != nil || result.Status != auth.LoginAuthenticated {
		t.Fatal(result, err)
	}
}

func TestIncompleteFinalCallbackIsRejectedBeforeTheBarrier(t *testing.T) {
	f, source := newRetryFixture(t)
	ctx := context.Background()
	issue(t, f)
	issue(t, f) // rows 1-2 are sealed
	source.mode = "failed-final"
	if _, err := f.store.ReadAudit(ctx, 0, 8); !errors.Is(err, ErrUnavailable) || source.conflicts != 1 {
		t.Fatalf("a token for an incomplete final callback was accepted: conflicts=%d err=%v", source.conflicts, err)
	}
}
