package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// issuingPATStore issues a new PAT for the user each time the user's PATs are
// listed, while issued is below limit: a PAT created during RevokeAllForUser.
type issuingPATStore struct {
	*testPATStore
	service *PATService
	issued  int
	limit   int
	tokens  []string
}

func (store *issuingPATStore) ListPATsForUser(ctx context.Context, userID string) ([]PATRecord, error) {
	if store.issued < store.limit {
		store.issued++
		token, _, err := store.service.Issue(ctx, "tenant-a", userID, []string{"turns:create"}, time.Hour)
		if err != nil {
			return nil, err
		}
		store.tokens = append(store.tokens, token)
	}
	return store.testPATStore.ListPATsForUser(ctx, userID)
}

func TestRevokeAllForUserRevokesPATsIssuedWhileItRuns(t *testing.T) {
	t.Parallel()

	for name, scenario := range map[string]struct {
		limit int
		err   error
	}{
		"converges": {limit: 2},
		"contended": {limit: 1 << 20, err: ErrPATStoreContended},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 8, 26, 11, 0, 0, 0, time.UTC)
			store := &issuingPATStore{testPATStore: newTestPATStore(), limit: scenario.limit}
			service, err := NewPATService(PATServiceConfig{Store: store, Now: func() time.Time { return now }, MaximumCASRetries: 4})
			if err != nil {
				t.Fatal(err)
			}
			store.service = service
			revoked, err := service.RevokeAllForUser(context.Background(), "user-a")
			if !errors.Is(err, scenario.err) {
				t.Fatalf("RevokeAllForUser() error = %v, want %v", err, scenario.err)
			}
			if scenario.err != nil {
				if revoked != nil || store.issued != 5 {
					t.Fatalf("contended: %d records, %d listings", len(revoked), store.issued)
				}
				return
			}
			if len(revoked) != 2 {
				t.Fatalf("revoked %d PATs, want 2", len(revoked))
			}
			for _, token := range store.tokens {
				if _, err := service.Authenticate(context.Background(), token, "turns:create"); !errors.Is(err, ErrCredentialRevoked) {
					t.Fatalf("PAT issued during RevokeAllForUser authenticates: %v", err)
				}
			}
		})
	}
}

func TestRevokeAllForUserRejectsAnInvalidUser(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 26, 11, 0, 0, 0, time.UTC)
	store := newTestPATStore()
	service, err := NewPATService(PATServiceConfig{Store: store, Now: func() time.Time { return now }, MaximumCASRetries: 4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.RevokeAllForUser(context.Background(), ""); !errors.Is(err, ErrInvalidCredential) {
		t.Fatal(err)
	}
	if revoked, err := service.RevokeAllForUser(context.Background(), "user-without-tokens"); err != nil || len(revoked) != 0 {
		t.Fatal(revoked, err)
	}
}
