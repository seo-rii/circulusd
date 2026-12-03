package authstate

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/auth"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/dependency"
	proof "github.com/hancomac/circulusd/internal/dependency/contracttest"
)

// Review 2026-12-02, P-8: two wrong passwords per lockout period kept the
// owner out, and nothing could release a locked account before the lockout
// expired.
func TestOperatorUnlockReleasesALockedAccountWithAnAuditRow(t *testing.T) {
	f := newAccountFixture(t, 2, false)
	for range 2 {
		f.now.Add(int64(time.Second))
		if result, err := f.authenticator.Authenticate(context.Background(), "alice", "wrong-password"); err != nil || result.Status != auth.LoginInvalidCredentials {
			t.Fatal(result, err)
		}
	}
	f.now.Add(int64(time.Second))
	if result, err := f.authenticator.Authenticate(context.Background(), "alice", f.password); err != nil || result.Status == auth.LoginAuthenticated {
		t.Fatal("fixture did not lock the account", result, err)
	}
	locked, err := f.store.LoadAccount(context.Background(), "alice")
	if err != nil || locked.LockedUntil.IsZero() {
		t.Fatal("account is not locked", err)
	}

	f.now.Add(int64(time.Second))
	unlocked, err := f.store.UnlockAccount(context.Background(), "alice")
	if err != nil || unlocked.FailedAttempts != 0 || !unlocked.LockedUntil.IsZero() || unlocked.Version != locked.Version+1 ||
		unlocked.PasswordHash != locked.PasswordHash || unlocked.Disabled {
		t.Fatalf("UnlockAccount() = %+v, %v", unlocked, err)
	}
	f.now.Add(int64(time.Second))
	if result, err := f.authenticator.Authenticate(context.Background(), "alice", f.password); err != nil || result.Status != auth.LoginAuthenticated {
		t.Fatal("unlocked account cannot log in", result, err)
	}

	// The unlock row is part of the verified chain, sealed or open, and the
	// object reopens with it.
	var kinds []string
	for after := uint64(0); ; {
		page, err := f.store.ReadAudit(context.Background(), after, 1024)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range page.Entries {
			kinds = append(kinds, entry.Kind)
			if entry.Kind == accountAuditUnlocked && (entry.AccountVersion != unlocked.Version || entry.Event.UserID != f.account.UserID || entry.Event.Status != "") {
				t.Fatalf("unlock row %+v", entry)
			}
			after = entry.Sequence
		}
		if after >= page.HeadSequence || len(page.Entries) == 0 {
			break
		}
	}
	if len(kinds) != 6 || kinds[4] != accountAuditUnlocked || kinds[5] != "login" {
		t.Fatalf("audit kinds = %v", kinds)
	}
	reopened, err := NewAccountStore(AccountConfig{Config: Config{Source: proof.Verify[Source](t, f.source.ProductionProofs, f.source, []dependency.AtomicGroup{AtomicAccountAudit}),
		TenantID: f.account.TenantID, Now: f.clock, AuditSegmentEntries: 2}, LoginPolicy: f.store.policy, PasswordParameters: f.store.passwordParameters})
	if err != nil {
		t.Fatal(err)
	}
	if current, err := reopened.LoadAccount(context.Background(), "alice"); err != nil || current.Version != unlocked.Version+1 {
		t.Fatal("reopened account state", err)
	}

	// Unlocking an account with nothing to clear writes nothing.
	head := f.store.mustHead(t)
	if again, err := f.store.UnlockAccount(context.Background(), "alice"); err != nil || again.Version != unlocked.Version+1 {
		t.Fatal(again.Version, err)
	}
	if f.store.mustHead(t) != head {
		t.Fatal("no-op unlock appended an audit row")
	}
	if _, err := f.store.UnlockAccount(context.Background(), "missing"); !errors.Is(err, auth.ErrAccountNotFound) {
		t.Fatal(err)
	}
	if _, err := f.store.UnlockAccount(context.Background(), "Not A Username"); !errors.Is(err, auth.ErrInvalidCredential) {
		t.Fatal(err)
	}
}

func TestOperatorUnlockDoesNotEnableADisabledAccount(t *testing.T) {
	f := newAccountFixture(t, 0, true)
	f.now.Add(int64(time.Second))
	if current, err := f.store.UnlockAccount(context.Background(), "alice"); err != nil || !current.Disabled || current.Version != 1 {
		t.Fatal(current, err)
	}
	if result, err := f.authenticator.Authenticate(context.Background(), "alice", f.password); err != nil || result.Status == auth.LoginAuthenticated {
		t.Fatal("disabled account logged in after unlock", result, err)
	}
}

func TestAnUnlockRowThatSkipsAVersionIsCorrupt(t *testing.T) {
	f := newAccountFixture(t, 0, false)
	for range 2 {
		f.now.Add(int64(time.Second))
		if _, err := f.authenticator.Authenticate(context.Background(), "alice", "wrong-password"); err != nil {
			t.Fatal(err)
		}
	}
	f.now.Add(int64(time.Second))
	if _, err := f.store.UnlockAccount(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	err := f.store.transact(context.Background(), false, func(state *accountState, _ time.Time) (bool, error) {
		// A self-consistent row and account that skip one version step.
		last := len(state.audit) - 1
		state.accounts[0].Version++
		entry := &state.audit[last]
		entry.AccountVersion = state.accounts[0].Version
		var err error
		if entry.AccountDigest, err = accountDigest(state.accounts[0]); err != nil {
			return false, err
		}
		if entry.Digest, err = canonical.StructuredDigest(accountAuditDomain, 1, accountAuditValue(*entry, false)); err != nil {
			return false, err
		}
		state.chain.headDigest = entry.Digest
		if err := f.store.validateState(state); err != nil {
			return false, err
		}
		return false, errors.New("accepted")
	})
	if !errors.Is(err, ErrCorruptState) {
		t.Fatal("unlock row skipping a version accepted", err)
	}
}

func (store *AccountStore) mustHead(t *testing.T) uint64 {
	t.Helper()
	page, err := store.ReadAudit(context.Background(), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	return page.HeadSequence
}
