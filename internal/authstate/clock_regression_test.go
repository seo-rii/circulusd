package authstate

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/auth"
)

// Review 2026-12-02 P-2: after the clock stepped back, a login for an existing
// username failed with ErrAuthenticationClock while a missing username got the
// normal invalid_credentials, which told the two apart despite the equalised
// password hashing.
func TestClockRegressionDoesNotDistinguishKnownFromUnknownUsernames(t *testing.T) {
	for _, mode := range []string{"after-login", "inside-creation-window"} {
		t.Run(mode, func(t *testing.T) {
			f := newAccountFixture(t, 0, false)
			ctx := context.Background()
			if mode == "after-login" {
				f.now.Add(int64(time.Second))
				if result, err := f.authenticator.Authenticate(ctx, "alice", f.password); err != nil || result.Status != auth.LoginAuthenticated {
					t.Fatal(result, err)
				}
			}
			f.now.Add(-int64(time.Minute))
			known, knownErr := f.authenticator.Authenticate(ctx, "alice", "wrong-password")
			unknown, unknownErr := f.authenticator.Authenticate(ctx, "nobody", "wrong-password")
			if knownErr != nil || unknownErr != nil || known != unknown || known.Status != auth.LoginInvalidCredentials {
				t.Fatalf("known=(%+v, %v) unknown=(%+v, %v)", known, knownErr, unknown, unknownErr)
			}
			// The real user is not locked out by the regression either.
			if result, err := f.authenticator.Authenticate(ctx, "alice", f.password); err != nil || result.Status != auth.LoginAuthenticated {
				t.Fatal("login refused while the clock is behind the chain head", result, err)
			}
			page, err := f.store.ReadAudit(ctx, 0, 1024)
			if err != nil {
				t.Fatal(err)
			}
			for i := 1; i < len(page.Entries); i++ {
				if page.Entries[i].CommittedAt.Before(page.Entries[i-1].CommittedAt) {
					t.Fatalf("commit time went backwards at row %d", page.Entries[i].Sequence)
				}
			}
			if reopened, err := f.store.LoadAccount(ctx, "alice"); err != nil || reopened.FailedAttempts != 0 {
				t.Fatal("state written during the regression does not reopen", err)
			}
		})
	}
}

// Review 2026-12-02 P-2: a leaked token could not be revoked, and no token
// issued, for as long as the clock was behind the audit chain head.
func TestClockRegressionDoesNotBlockRevocationOrIssue(t *testing.T) {
	for _, step := range []time.Duration{time.Minute, 500 * time.Millisecond} {
		t.Run(step.String(), func(t *testing.T) {
			f := newFixture(t, 0)
			ctx := context.Background()
			token, used := issue(t, f)
			_, idle := issue(t, f)
			f.now.Add(int64(time.Second))
			if _, err := f.service.Authenticate(ctx, token, "events:read"); err != nil {
				t.Fatal(err)
			}
			lastUse := f.clock()
			f.now.Add(-int64(time.Second) - int64(step)) // behind both the last use and the issue time

			revoked, err := f.service.Revoke(ctx, used.ID)
			if err != nil || revoked.RevokedAt == nil || !revoked.RevokedAt.Equal(lastUse) {
				t.Fatalf("revoke of a recently used PAT: %v", err)
			}
			revoked, err = f.service.Revoke(ctx, idle.ID)
			if err != nil || revoked.RevokedAt == nil || !revoked.RevokedAt.Equal(idle.IssuedAt) {
				t.Fatalf("revoke of a never-used PAT: %v", err)
			}
			if _, err := f.service.Authenticate(ctx, token, "events:read"); !errors.Is(err, auth.ErrCredentialRevoked) {
				t.Fatalf("revoked PAT still authenticates: %v", err)
			}
			if _, _, err := f.service.Issue(ctx, f.tenant, f.user, []string{"events:read"}, time.Hour); err != nil {
				t.Fatalf("issue while the clock is behind the chain head: %v", err)
			}
			entries := readAll(t, f.store)
			if len(entries) != 6 {
				t.Fatal(len(entries))
			}
			for i := 1; i < len(entries); i++ {
				if entries[i].CommittedAt.Before(entries[i-1].CommittedAt) {
					t.Fatalf("commit time went backwards at row %d", entries[i].Sequence)
				}
			}
		})
	}
}

func TestRevocationRetriesBackOffAndStopOnCancellation(t *testing.T) {
	f := newFixture(t, 0)
	_, record := issue(t, f)
	f.source.failBarrier = true
	before := f.source.transactions.Load()
	started := time.Now()
	if _, err := f.store.RevokePAT(context.Background(), record.ID, f.clock()); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	// 5ms doubling over the seven waits between eight attempts is 635ms.
	if attempts, elapsed := f.source.transactions.Load()-before, time.Since(started); attempts != revokeAttempts || elapsed < 600*time.Millisecond {
		t.Fatalf("attempts=%d elapsed=%v: retries ran back to back", attempts, elapsed)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	before = f.source.transactions.Load()
	if _, err := f.store.RevokePAT(ctx, record.ID, f.clock()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if attempts := f.source.transactions.Load() - before; attempts >= revokeAttempts {
		t.Fatalf("cancellation did not stop the retries: attempts=%d", attempts)
	}
}
