package authstate

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/auth"
	"github.com/hancomac/circulusd/internal/identity"
)

// Review 2026-12-02, P-9: there was no way to revoke every PAT of a user, so
// the tokens of a user who must lose access kept working until each one was
// found and revoked by ID.
func TestRevokeAllForUserRevokesOnlyThatUsersLiveTokens(t *testing.T) {
	f := newFixture(t, 4)
	other, err := (identity.Generator{Random: bytes.NewReader(bytes.Repeat([]byte{7}, 16))}).New(identity.Subject)
	if err != nil {
		t.Fatal(err)
	}
	var tokens []string
	var records []auth.PATRecord
	for range 6 {
		f.now.Add(int64(time.Millisecond))
		token, record := issue(t, f)
		tokens, records = append(tokens, token), append(records, record)
	}
	f.now.Add(int64(time.Millisecond))
	short, shortRecord, err := f.service.Issue(context.Background(), f.tenant, f.user, []string{"events:read"}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f.now.Add(int64(time.Millisecond))
	kept, keptRecord, err := f.service.Issue(context.Background(), f.tenant, other.String(), []string{"turns:create"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.now.Add(int64(time.Millisecond))
	if _, err := f.service.Revoke(context.Background(), records[0].ID); err != nil {
		t.Fatal(err)
	}
	// shortRecord has expired by the clock; it is revoked anyway, so a clock
	// read ahead now and corrected later cannot bring it back.
	f.now.Add(int64(2 * time.Second))
	before, err := f.store.ReadAudit(context.Background(), 0, 1)
	if err != nil {
		t.Fatal(err)
	}

	revoked, err := f.service.RevokeAllForUser(context.Background(), f.user)
	if err != nil || len(revoked) != 6 {
		t.Fatalf("RevokeAllForUser() = %d records, %v", len(revoked), err)
	}
	expiredRevoked := false
	for _, record := range revoked {
		if record.UserID != f.user || record.RevokedAt == nil || record.ID == records[0].ID {
			t.Fatalf("revoked %s", record.ID)
		}
		expiredRevoked = expiredRevoked || record.ID == shortRecord.ID
	}
	if !expiredRevoked {
		t.Fatal("a PAT that looks expired was left unrevoked")
	}
	for _, token := range append(tokens, short) {
		if _, err := f.service.Authenticate(context.Background(), token, "events:read"); err == nil {
			t.Fatal("a token of the user still authenticates")
		}
	}
	if principal, err := f.service.Authenticate(context.Background(), kept, "turns:create"); err != nil || principal.PATID != keptRecord.ID {
		t.Fatal("another user's token was revoked", err)
	}
	revocations := 0
	for after := before.HeadSequence; ; {
		page, err := f.store.ReadAudit(context.Background(), after, 1024)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range page.Entries {
			if entry.Event.Kind == auth.PATAuditRevoked {
				revocations++
				if entry.Event.UserID != f.user {
					t.Fatal("revocation audited for another user")
				}
			}
			after = entry.Sequence
		}
		if after >= page.HeadSequence || len(page.Entries) == 0 {
			break
		}
	}
	if revocations != 6 {
		t.Fatalf("revocation audit rows = %d, want 6", revocations)
	}
	listed, err := f.store.ListPATsForUser(context.Background(), f.user)
	if err != nil || len(listed) != 7 {
		t.Fatalf("ListPATsForUser() = %d, %v", len(listed), err)
	}
	if again, err := f.service.RevokeAllForUser(context.Background(), f.user); err != nil || len(again) != 0 {
		t.Fatalf("second RevokeAllForUser() = %d, %v", len(again), err)
	}
	if _, err := f.store.ListPATsForUser(context.Background(), "user-without-typed-id"); !errors.Is(err, auth.ErrInvalidCredential) {
		t.Fatal(err)
	}
	if listed, err := f.store.ListPATsForUser(context.Background(), typedID(t, identity.Subject)+"x"); err == nil || len(listed) != 0 {
		t.Fatal("malformed user ID listed", err)
	}
}
