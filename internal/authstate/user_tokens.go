package authstate

import (
	"context"
	"time"

	"github.com/hancomac/circulusd/internal/auth"
	"github.com/hancomac/circulusd/internal/identity"
)

// ListPATsForUser returns every record of userID in this tenant, revoked and
// expired ones included. It changes nothing.
func (store *PATStore) ListPATsForUser(ctx context.Context, userID string) ([]auth.PATRecord, error) {
	if err := store.ready(ctx); err != nil {
		return nil, err
	}
	if _, err := identity.Parse(identity.Subject, userID); err != nil {
		return nil, auth.ErrInvalidCredential
	}
	var result []auth.PATRecord
	err := store.transact(ctx, false, func(state *durableState, _ time.Time) (bool, error) {
		result = nil
		for _, record := range state.records {
			if record.UserID == userID {
				result = append(result, cloneRecord(record))
			}
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
