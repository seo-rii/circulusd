package authstate

import (
	"context"
	"time"

	"github.com/hancomac/circulusd/internal/auth"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/celld"
)

// Failed logins for usernames that have no account are unauthenticated input.
// They are kept out of the account object and its audit chain, in a separate
// fixed-size record per tenant: a saturating total, the first and latest
// attempt times, and a ring of the most recent attempts. Its size never grows
// with traffic, and it cannot block or contend with real account logins.
const (
	unknownLoginSchemaVersion = int64(1)
	unknownLoginRingEntries   = 64
	unknownLoginStateBytes    = 64 << 10
)

// UnknownLoginAttempt is one retained attempt against a missing username.
type UnknownLoginAttempt struct {
	At       time.Time
	Username string
}

// UnknownLoginSummary is the bounded record of attempts against missing
// usernames. Recent holds at most 64 attempts, oldest first; Total counts
// every recorded attempt (saturating at 2^53-1).
type UnknownLoginSummary struct {
	TenantID, ObjectID string
	Total              uint64
	FirstAt, LastAt    time.Time
	Recent             []UnknownLoginAttempt
}

func (UnknownLoginSummary) String() string   { return "authstate-unknown-login-summary<redacted>" }
func (UnknownLoginSummary) GoString() string { return "authstate-unknown-login-summary<redacted>" }

type unknownLoginState struct {
	total           uint64
	firstAt, lastAt time.Time
	recent          []UnknownLoginAttempt
}

// recordUnknownLogin first confirms, in the account object, that the
// username still has no account (a missing-account proof cannot be applied to
// an existing account), then records the attempt in the bounded record.
func (store *AccountStore) recordUnknownLogin(ctx context.Context, event auth.LoginAuditEvent) error {
	if err := store.transact(ctx, false, func(state *accountState, _ time.Time) (bool, error) {
		for _, account := range state.accounts {
			if account.Username == event.Username {
				return false, auth.ErrAccountVersionConflict
			}
		}
		return false, nil
	}); err != nil {
		return err
	}
	return store.objectTransaction(ctx, store.unknownObjectID, func(tx celld.Transaction) error {
		bytes, err := tx.ReadState()
		if err != nil {
			return store.safeError(ctx, err)
		}
		state, err := store.decodeUnknownLogins(bytes)
		if err != nil {
			return err
		}
		now := store.now().UTC()
		if !validNow(now) || now.Before(event.At) {
			return auth.ErrAuthenticationClock
		}
		if state.total < maximumInteger {
			state.total++
		}
		if state.firstAt.IsZero() {
			state.firstAt = event.At
		}
		if event.At.After(state.lastAt) {
			state.lastAt = event.At
		}
		state.recent = append(state.recent, UnknownLoginAttempt{At: event.At, Username: event.Username})
		if len(state.recent) > unknownLoginRingEntries {
			state.recent = append([]UnknownLoginAttempt(nil), state.recent[len(state.recent)-unknownLoginRingEntries:]...)
		}
		encoded, err := store.encodeUnknownLogins(state)
		if err != nil {
			return err
		}
		if err := tx.WriteState(encoded); err != nil {
			return store.safeError(ctx, err)
		}
		return nil
	})
}

// ReadUnknownLogins returns the bounded record of attempts against missing
// usernames.
func (store *AccountStore) ReadUnknownLogins(ctx context.Context) (UnknownLoginSummary, error) {
	if err := store.ready(ctx); err != nil {
		return UnknownLoginSummary{}, err
	}
	var result UnknownLoginSummary
	err := store.objectTransaction(ctx, store.unknownObjectID, func(tx celld.Transaction) error {
		bytes, err := tx.ReadState()
		if err != nil {
			return store.safeError(ctx, err)
		}
		state, err := store.decodeUnknownLogins(bytes)
		if err != nil {
			return err
		}
		result = UnknownLoginSummary{TenantID: store.tenantID, ObjectID: store.unknownObjectID, Total: state.total,
			FirstAt: state.firstAt, LastAt: state.lastAt, Recent: append([]UnknownLoginAttempt(nil), state.recent...)}
		return nil
	})
	if err != nil {
		return UnknownLoginSummary{}, err
	}
	return result, nil
}

func unknownLoginOptions() canonical.Options {
	return canonical.Options{MaxBytes: unknownLoginStateBytes, MaxDepth: 4, MaxItems: 8 * unknownLoginRingEntries}
}

func optionalTime(at time.Time) canonical.Value {
	if at.IsZero() {
		return nil
	}
	return timeText(at)
}

func (store *AccountStore) encodeUnknownLogins(state unknownLoginState) ([]byte, error) {
	if !validUnknownLogins(state) {
		return nil, ErrCorruptState
	}
	recent := make(canonical.Array, len(state.recent))
	for i, attempt := range state.recent {
		recent[i] = canonical.Map{"at": timeText(attempt.At), "username": attempt.Username}
	}
	encoded, err := canonical.Encode(canonical.Map{"version": unknownLoginSchemaVersion, "tenantId": store.tenantID, "total": state.total,
		"firstAt": optionalTime(state.firstAt), "lastAt": optionalTime(state.lastAt), "recent": recent}, unknownLoginOptions())
	if err != nil {
		return nil, ErrCapacity
	}
	return encoded, nil
}

func (store *AccountStore) decodeUnknownLogins(bytes []byte) (unknownLoginState, error) {
	if len(bytes) == 0 {
		return unknownLoginState{}, nil
	}
	value, err := canonical.Decode(bytes, unknownLoginOptions())
	if err != nil {
		return unknownLoginState{}, ErrCorruptState
	}
	m, ok := exactMap(value, "version", "tenantId", "total", "firstAt", "lastAt", "recent")
	if !ok || m["version"] != unknownLoginSchemaVersion || m["tenantId"] != store.tenantID {
		return unknownLoginState{}, ErrCorruptState
	}
	var state unknownLoginState
	if state.total, ok = integer(m["total"]); !ok {
		return unknownLoginState{}, ErrCorruptState
	}
	for key, target := range map[string]*time.Time{"firstAt": &state.firstAt, "lastAt": &state.lastAt} {
		if m[key] == nil {
			continue
		}
		if *target, ok = parseTime(m[key]); !ok {
			return unknownLoginState{}, ErrCorruptState
		}
	}
	recent, ok := m["recent"].(canonical.Array)
	if !ok || len(recent) > unknownLoginRingEntries {
		return unknownLoginState{}, ErrCorruptState
	}
	for _, raw := range recent {
		entry, ok := exactMap(raw, "at", "username")
		if !ok {
			return unknownLoginState{}, ErrCorruptState
		}
		at, atOK := parseTime(entry["at"])
		username, usernameOK := entry["username"].(string)
		if !atOK || !usernameOK {
			return unknownLoginState{}, ErrCorruptState
		}
		state.recent = append(state.recent, UnknownLoginAttempt{At: at, Username: username})
	}
	if !validUnknownLogins(state) {
		return unknownLoginState{}, ErrCorruptState
	}
	return state, nil
}

func validUnknownLogins(state unknownLoginState) bool {
	if len(state.recent) > unknownLoginRingEntries || state.total > maximumInteger || uint64(len(state.recent)) > state.total ||
		(state.total == 0) != state.firstAt.IsZero() || state.firstAt.IsZero() != state.lastAt.IsZero() ||
		(!state.firstAt.IsZero() && state.lastAt.Before(state.firstAt)) {
		return false
	}
	for _, attempt := range state.recent {
		if !validNow(attempt.At) || !usernamePattern.MatchString(attempt.Username) || attempt.At.After(state.lastAt) {
			return false
		}
	}
	return true
}
