package authstate

import (
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hancomac/circulusd/internal/auth"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/celld"
	"github.com/hancomac/circulusd/internal/identity"
)

// accountAuditUnlocked is the audit kind of AccountStore.UnlockAccount.
const accountAuditUnlocked = "unlocked"

// accountState is one decoded account object: every account and the open
// audit tail. Attempts against unknown usernames are not part of this object.
type accountState struct {
	tenantID      string
	accounts      []auth.Account
	chain         auditChain
	audit         []AccountAuditEntry
	creationTimes map[string]time.Time // accounts whose creation row is still open
}

func (state *accountState) appendAudit(kind string, event auth.LoginAuditEvent, account auth.Account, now time.Time) error {
	if state.chain.headSequence >= maximumInteger || state.chain.tailLength() >= state.chain.segmentEntries {
		return ErrCapacity
	}
	if !validNow(now) || now.Before(event.At) || (state.chain.headSequence > 0 && now.Before(state.chain.headCommittedAt)) {
		return auth.ErrAuthenticationClock
	}
	entry := AccountAuditEntry{Sequence: state.chain.headSequence + 1, PreviousDigest: state.chain.headDigest, Kind: kind, Event: event,
		CommittedAt: now, AccountVersion: account.Version}
	digest, err := accountDigest(account)
	if err != nil {
		return ErrInvalidRequest
	}
	entry.AccountDigest = digest
	if entry.Digest, err = canonical.StructuredDigest(accountAuditDomain, 1, accountAuditValue(entry, false)); err != nil {
		return ErrInvalidRequest
	}
	state.audit = append(state.audit, entry)
	state.chain.headSequence, state.chain.headDigest, state.chain.headCommittedAt = entry.Sequence, entry.Digest, now
	return nil
}

func (state *accountState) sealIfFull(tx celld.Transaction, objectID string) error {
	if state.chain.tailLength() < state.chain.segmentEntries {
		return nil
	}
	entries := make(canonical.Array, len(state.audit))
	for i, entry := range state.audit {
		entries[i] = accountAuditValue(entry, true)
	}
	if err := state.chain.sealSegment(tx, objectID, state.tenantID, entries, state.audit[len(state.audit)-1].Digest); err != nil {
		return err
	}
	state.audit = nil
	return nil
}

func (store *AccountStore) encodeState(state *accountState) ([]byte, error) {
	sort.Slice(state.accounts, func(i, j int) bool { return state.accounts[i].Username < state.accounts[j].Username })
	if err := store.validateState(state); err != nil {
		return nil, err
	}
	accounts := make(canonical.Array, len(state.accounts))
	for i, account := range state.accounts {
		accounts[i] = accountValue(account)
	}
	audit := make(canonical.Array, len(state.audit))
	for i, entry := range state.audit {
		audit[i] = accountAuditValue(entry, true)
	}
	bytes, err := canonical.Encode(canonical.Map{"version": stateSchemaVersion, "tenantId": state.tenantID, "policy": store.policyValue(),
		"accounts": accounts, "chain": state.chain.value(), "audit": audit}, stateOptions(store.limits))
	if err != nil {
		return nil, ErrCapacity
	}
	return bytes, nil
}

func (store *AccountStore) decodeState(bytes []byte) (*accountState, error) {
	if len(bytes) == 0 {
		return &accountState{tenantID: store.tenantID, chain: newChain(store.limits.segmentEntries), creationTimes: map[string]time.Time{}}, nil
	}
	if len(bytes) > store.limits.stateBytes {
		return nil, ErrCapacity
	}
	value, err := canonical.Decode(bytes, stateOptions(store.limits))
	if err != nil {
		return nil, ErrCorruptState
	}
	if m, ok := value.(canonical.Map); ok && m["tenantId"] == store.tenantID && m["version"] != stateSchemaVersion {
		return nil, ErrUnsupportedSchema
	}
	m, ok := exactMap(value, "version", "tenantId", "policy", "accounts", "chain", "audit")
	if !ok || m["version"] != stateSchemaVersion || m["tenantId"] != store.tenantID || !store.matchesPolicy(m["policy"]) {
		return nil, ErrCorruptState
	}
	chain, err := parseChain(m["chain"])
	if err != nil {
		return nil, err
	}
	accounts, ok := m["accounts"].(canonical.Array)
	if !ok || len(accounts) > store.limits.records {
		return nil, ErrCorruptState
	}
	audit, ok := m["audit"].(canonical.Array)
	if !ok || uint64(len(audit)) != chain.tailLength() {
		return nil, ErrCorruptState
	}
	state := &accountState{tenantID: store.tenantID, chain: chain, accounts: make([]auth.Account, len(accounts)), audit: make([]AccountAuditEntry, len(audit))}
	for i, value := range accounts {
		account, err := parseAccount(value)
		if err != nil {
			return nil, err
		}
		state.accounts[i] = account
	}
	for i, value := range audit {
		entry, err := parseAccountAudit(value)
		if err != nil {
			return nil, err
		}
		state.audit[i] = entry
	}
	if err := store.validateState(state); err != nil {
		return nil, err
	}
	return state, nil
}

// validateState checks every account and the open audit tail. Each account's
// latest open row must bind its exact current state; sealed rows are verified
// when read.
func (store *AccountStore) validateState(state *accountState) error {
	if state.tenantID != store.tenantID || len(state.accounts) > store.limits.records {
		return ErrCapacity
	}
	if !state.chain.valid() || uint64(len(state.audit)) != state.chain.tailLength() {
		return ErrCorruptState
	}
	accounts := make(map[string]auth.Account, len(state.accounts))
	users := make(map[string]bool, len(state.accounts))
	for i, account := range state.accounts {
		if !store.validAccount(account) || users[account.UserID] || (i > 0 && state.accounts[i-1].Username >= account.Username) {
			return ErrCorruptState
		}
		accounts[account.Username], users[account.UserID] = account, true
	}
	latest := make(map[string]AccountAuditEntry, len(accounts))
	creationTimes := make(map[string]time.Time)
	previous := state.chain.sealedDigest
	var committed time.Time
	for i, entry := range state.audit {
		account, exists := accounts[entry.Event.Username]
		if !exists || entry.Sequence != state.chain.sealedSequence+uint64(i+1) || entry.PreviousDigest != previous || !validDigest(entry.Digest) ||
			!validNow(entry.CommittedAt) || !validNow(entry.Event.At) || entry.CommittedAt.Before(entry.Event.At) ||
			(!committed.IsZero() && entry.CommittedAt.Before(committed)) || entry.Event.TenantID != store.tenantID ||
			entry.Event.UserID != account.UserID || !validDigest(entry.AccountDigest) || entry.AccountVersion < 1 || entry.AccountVersion > account.Version {
			return ErrCorruptState
		}
		digest, err := canonical.StructuredDigest(accountAuditDomain, 1, accountAuditValue(entry, false))
		if err != nil || digest != entry.Digest {
			return ErrCorruptState
		}
		prior, seen := latest[entry.Event.Username]
		switch entry.Kind {
		case "created":
			if seen || entry.AccountVersion != 1 || entry.Event.Status != "" {
				return ErrCorruptState
			}
			creationTimes[entry.Event.Username] = entry.Event.At
		case "login":
			if created, ok := creationTimes[entry.Event.Username]; ok && entry.Event.At.Before(created) {
				return ErrCorruptState
			}
			advance := uint64(0)
			if seen {
				advance = entry.AccountVersion - min(entry.AccountVersion, prior.AccountVersion)
				if entry.AccountVersion < prior.AccountVersion {
					return ErrCorruptState
				}
			}
			switch entry.Event.Status {
			case auth.LoginAuthenticated, auth.LoginInvalidCredentials:
				if (seen && advance != 1) || entry.AccountVersion < 2 {
					return ErrCorruptState
				}
			case auth.LoginLocked:
				if seen && advance > 1 {
					return ErrCorruptState
				}
			case auth.LoginDisabled:
				if seen && advance != 0 {
					return ErrCorruptState
				}
			default:
				return ErrCorruptState
			}
		case accountAuditUnlocked:
			// Operator recovery clears failures and lockout; it is one
			// version step and carries no login status.
			if (seen && entry.AccountVersion != prior.AccountVersion+1) || entry.AccountVersion < 2 || entry.Event.Status != "" {
				return ErrCorruptState
			}
		default:
			return ErrCorruptState
		}
		latest[entry.Event.Username] = entry
		previous, committed = entry.Digest, entry.CommittedAt
	}
	if len(state.audit) > 0 && (previous != state.chain.headDigest || !committed.Equal(state.chain.headCommittedAt)) {
		return ErrCorruptState
	}
	for username, entry := range latest {
		account := accounts[username]
		digest, err := accountDigest(account)
		if err != nil || digest != entry.AccountDigest || account.Version != entry.AccountVersion {
			return ErrCorruptState
		}
	}
	state.creationTimes = creationTimes
	return nil
}

func (store *AccountStore) policyValue() canonical.Map {
	p := store.passwordParameters
	return canonical.Map{"maximumFailures": uint64(store.policy.MaximumFailures), "lockoutNanoseconds": int64(store.policy.LockoutDuration),
		"memoryKiB": uint64(p.MemoryKiB), "iterations": uint64(p.Iterations), "parallelism": uint64(p.Parallelism), "saltBytes": uint64(p.SaltBytes), "keyBytes": uint64(p.KeyBytes)}
}

func (store *AccountStore) matchesPolicy(value canonical.Value) bool {
	m, ok := exactMap(value, "maximumFailures", "lockoutNanoseconds", "memoryKiB", "iterations", "parallelism", "saltBytes", "keyBytes")
	if !ok {
		return false
	}
	for key, want := range store.policyValue() {
		n, ok := integer(m[key])
		if !ok {
			return false
		}
		switch expected := want.(type) {
		case uint64:
			if n != expected {
				return false
			}
		case int64:
			if n != uint64(expected) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func accountValue(account auth.Account) canonical.Map {
	var locked, authenticated canonical.Value
	if !account.LockedUntil.IsZero() {
		locked = timeText(account.LockedUntil)
	}
	if !account.LastAuthenticatedAt.IsZero() {
		authenticated = timeText(account.LastAuthenticatedAt)
	}
	return canonical.Map{"tenantId": account.TenantID, "userId": account.UserID, "username": account.Username, "passwordHash": account.PasswordHash,
		"disabled": account.Disabled, "failedAttempts": uint64(account.FailedAttempts), "lockedUntil": locked, "lastAuthenticatedAt": authenticated, "version": account.Version}
}

func accountDigest(account auth.Account) (string, error) {
	return canonical.StructuredDigest("circulusd.auth.account-state", 1, accountValue(account))
}

func parseAccount(value canonical.Value) (auth.Account, error) {
	r := auth.Account{}
	m, ok := exactMap(value, "tenantId", "userId", "username", "passwordHash", "disabled", "failedAttempts", "lockedUntil", "lastAuthenticatedAt", "version")
	if !ok {
		return r, ErrCorruptState
	}
	for key, target := range map[string]*string{"tenantId": &r.TenantID, "userId": &r.UserID, "username": &r.Username, "passwordHash": &r.PasswordHash} {
		text, ok := m[key].(string)
		if !ok {
			return r, ErrCorruptState
		}
		*target = text
	}
	if r.Disabled, ok = m["disabled"].(bool); !ok {
		return r, ErrCorruptState
	}
	failed, ok := integer(m["failedAttempts"])
	if !ok || failed > 100 {
		return r, ErrCorruptState
	}
	r.FailedAttempts = uint32(failed)
	if r.Version, ok = integer(m["version"]); !ok {
		return r, ErrCorruptState
	}
	if m["lockedUntil"] != nil {
		if r.LockedUntil, ok = parseTime(m["lockedUntil"]); !ok {
			return r, ErrCorruptState
		}
	}
	if m["lastAuthenticatedAt"] != nil {
		if r.LastAuthenticatedAt, ok = parseTime(m["lastAuthenticatedAt"]); !ok {
			return r, ErrCorruptState
		}
	}
	return r, nil
}

func accountAuditValue(entry AccountAuditEntry, withDigest bool) canonical.Map {
	value := canonical.Map{"sequence": entry.Sequence, "previousDigest": entry.PreviousDigest, "accountVersion": entry.AccountVersion, "accountDigest": entry.AccountDigest,
		"kind": entry.Kind, "committedAt": timeText(entry.CommittedAt), "event": canonical.Map{"at": timeText(entry.Event.At), "username": entry.Event.Username,
			"tenantId": entry.Event.TenantID, "userId": entry.Event.UserID, "status": string(entry.Event.Status)}}
	if withDigest {
		value["digest"] = entry.Digest
	}
	return value
}

func parseAccountAudit(value canonical.Value) (AccountAuditEntry, error) {
	r := AccountAuditEntry{}
	m, ok := exactMap(value, "sequence", "previousDigest", "digest", "accountVersion", "accountDigest", "kind", "committedAt", "event")
	if !ok {
		return r, ErrCorruptState
	}
	if r.Sequence, ok = integer(m["sequence"]); !ok {
		return r, ErrCorruptState
	}
	if r.AccountVersion, ok = integer(m["accountVersion"]); !ok {
		return r, ErrCorruptState
	}
	for key, target := range map[string]*string{"previousDigest": &r.PreviousDigest, "digest": &r.Digest, "accountDigest": &r.AccountDigest, "kind": &r.Kind} {
		text, ok := m[key].(string)
		if !ok {
			return r, ErrCorruptState
		}
		*target = text
	}
	if r.CommittedAt, ok = parseTime(m["committedAt"]); !ok {
		return r, ErrCorruptState
	}
	e, ok := exactMap(m["event"], "at", "username", "tenantId", "userId", "status")
	if !ok {
		return r, ErrCorruptState
	}
	if r.Event.At, ok = parseTime(e["at"]); !ok {
		return r, ErrCorruptState
	}
	for key, target := range map[string]*string{"username": &r.Event.Username, "tenantId": &r.Event.TenantID, "userId": &r.Event.UserID} {
		text, ok := e[key].(string)
		if !ok {
			return r, ErrCorruptState
		}
		*target = text
	}
	status, ok := e["status"].(string)
	if !ok {
		return r, ErrCorruptState
	}
	r.Event.Status = auth.LoginStatus(status)
	return r, nil
}

func (store *AccountStore) validAccount(account auth.Account) bool {
	if account.TenantID != store.tenantID || !usernamePattern.MatchString(account.Username) ||
		account.Version < 1 || account.Version > maximumInteger || account.FailedAttempts > store.policy.MaximumFailures || !store.validPasswordHash(account.PasswordHash) {
		return false
	}
	if _, err := identity.Parse(identity.Subject, account.UserID); err != nil {
		return false
	}
	if !account.LockedUntil.IsZero() && !validNow(account.LockedUntil) {
		return false
	}
	if !account.LastAuthenticatedAt.IsZero() && !validNow(account.LastAuthenticatedAt) {
		return false
	}
	return true
}

func sameAccount(a, b auth.Account) bool {
	return a.TenantID == b.TenantID && a.UserID == b.UserID && a.Username == b.Username && a.PasswordHash == b.PasswordHash &&
		a.Disabled == b.Disabled && a.FailedAttempts == b.FailedAttempts && a.LockedUntil.Equal(b.LockedUntil) &&
		a.LastAuthenticatedAt.Equal(b.LastAuthenticatedAt) && a.Version == b.Version
}

func validPasswordParameters(p auth.Argon2idParams) bool {
	return p.MemoryKiB >= 8*1024 && p.MemoryKiB <= 256*1024 && p.Iterations >= 1 && p.Iterations <= 5 && p.Parallelism >= 1 && p.Parallelism <= 4 &&
		p.MemoryKiB >= 8*uint32(p.Parallelism) && p.SaltBytes >= 16 && p.SaltBytes <= 64 && p.KeyBytes >= 16 && p.KeyBytes <= 64
}

func (store *AccountStore) validPasswordHash(hash string) bool {
	if len(hash) > 512 {
		return false
	}
	p := store.passwordParameters
	prefix := fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$", p.MemoryKiB, p.Iterations, p.Parallelism)
	encoded, found := strings.CutPrefix(hash, prefix)
	if !found {
		return false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 2 {
		return false
	}
	for i, size := range []uint32{p.SaltBytes, p.KeyBytes} {
		bytes, err := base64.RawStdEncoding.Strict().DecodeString(parts[i])
		if err != nil || len(bytes) != int(size) || base64.RawStdEncoding.EncodeToString(bytes) != parts[i] {
			return false
		}
	}
	return true
}
