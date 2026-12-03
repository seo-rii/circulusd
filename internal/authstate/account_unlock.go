package authstate

import (
	"context"
	"time"

	"github.com/hancomac/circulusd/internal/auth"
)

// UnlockAccount is trusted operator recovery, never a login or self-service
// action. It clears the failure count and any lockout of username and appends
// an "unlocked" audit row bound to the new account state, atomically. An
// account with no failures and no lockout is returned unchanged and nothing is
// written. It does not enable a disabled account or change its password.
func (store *AccountStore) UnlockAccount(ctx context.Context, username string) (auth.Account, error) {
	if err := store.ready(ctx); err != nil {
		return auth.Account{}, err
	}
	if !usernamePattern.MatchString(username) {
		return auth.Account{}, auth.ErrInvalidCredential
	}
	var result auth.Account
	err := store.transact(ctx, false, func(state *accountState, now time.Time) (bool, error) {
		result = auth.Account{}
		for index, current := range state.accounts {
			if current.Username != username {
				continue
			}
			if current.FailedAttempts == 0 && current.LockedUntil.IsZero() {
				result = current
				return false, nil
			}
			if !validNow(now) {
				return false, auth.ErrAuthenticationClock
			}
			if current.Version >= maximumInteger {
				return false, ErrCapacity
			}
			next := current
			next.FailedAttempts, next.LockedUntil = 0, time.Time{}
			next.Version++
			state.accounts[index] = next
			event := auth.LoginAuditEvent{At: now, Username: username, TenantID: current.TenantID, UserID: current.UserID}
			if err := state.appendAudit(accountAuditUnlocked, event, next, now); err != nil {
				return false, err
			}
			result = next
			return true, nil
		}
		return false, auth.ErrAccountNotFound
	})
	if err != nil {
		return auth.Account{}, err
	}
	return result, nil
}
