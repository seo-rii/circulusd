package auth

import (
	"context"
	"errors"
)

// RevokeAllForUser revokes every PAT of userID that is not already revoked,
// and returns the records it revoked. A PAT that looks expired is revoked as
// well: expiry is judged by the wall clock, and a clock that reads ahead now
// and is corrected later would make a skipped PAT authenticate again. Each revocation goes through
// PATStore.RevokePAT, so it is applied to the current record and audited like
// Revoke. It lists the user's PATs again after each pass and stops only when a
// listing shows none left to revoke, so a PAT issued while it runs is revoked
// too; if PATs are still left after maximumCASRetries passes it returns
// ErrPATStoreContended. It is
// not atomic across PATs: on an error, the PATs revoked so far stay revoked
// and calling it again finishes the rest.
func (service *PATService) RevokeAllForUser(ctx context.Context, userID string) ([]PATRecord, error) {
	if ctx == nil {
		return nil, errors.New("PAT context is required")
	}
	if err := validateBoundedText(userID); err != nil {
		return nil, ErrInvalidCredential
	}
	var revoked []PATRecord
	for pass := uint32(0); ; pass++ {
		records, err := service.store.ListPATsForUser(ctx, userID)
		if err != nil {
			return nil, err
		}
		var pending []string
		for _, record := range records {
			if record.UserID != userID || validatePATRecord(record) != nil {
				return nil, ErrInvalidCredential
			}
			if record.RevokedAt == nil {
				pending = append(pending, record.ID)
			}
		}
		if len(pending) == 0 {
			return revoked, nil
		}
		if pass == service.maximumCASRetries {
			return nil, ErrPATStoreContended
		}
		for _, id := range pending {
			next, err := service.Revoke(ctx, id)
			if err != nil {
				return nil, err
			}
			if next.UserID != userID {
				return nil, ErrInvalidCredential
			}
			revoked = append(revoked, next)
		}
	}
}
