// Package authstate binds authentication persistence to one independently
// qualified native transaction source. It owns no process-local durable state.
package authstate

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/hancomac/circulusd/internal/auth"
	"github.com/hancomac/circulusd/internal/celld"
	"github.com/hancomac/circulusd/internal/dependency"
	"github.com/hancomac/circulusd/internal/identity"
)

const AtomicCredentialAudit dependency.AtomicGroup = "credential-audit"

var (
	ErrInvalidConfiguration = errors.New("authstate: invalid configuration")
	ErrInvalidRequest       = errors.New("authstate: invalid request")
	ErrUnavailable          = errors.New("authstate: durable authentication unavailable")
	ErrCorruptState         = errors.New("authstate: corrupt durable authentication state")
	ErrCapacity             = errors.New("authstate: durable authentication capacity exhausted")
)

// Source must serialize one object's read/write set, roll back every callback
// error, and confirm the exact commit token's durability. Sealed audit
// segments are immutable receipts of the same object, so receipts must commit
// atomically with the state that drops their rows. Its native probe must
// attest the operational implementation, including credential/audit atomicity.
// Wrapping a file fixture or memory store cannot create that qualification.
type Source interface {
	celld.Storage
	dependency.ProductionProbe
}

// Config bounds one tenant object. AuditSegmentEntries is the number of audit
// rows sealed together into one immutable segment receipt (default 128, at
// most 512); it applies when the object is first written and is persisted, so
// later configuration changes do not re-segment an existing chain.
type Config struct {
	Source              dependency.Verified[Source]
	TenantID            string
	Now                 func() time.Time
	MaximumRecords      int
	AuditSegmentEntries int
	MaximumStateBytes   int
}

func (Config) String() string   { return "authstate-config<redacted>" }
func (Config) GoString() string { return "authstate-config<redacted>" }

type PATStore struct {
	source   Source
	binding  dependency.Verified[Source]
	tenantID string
	objectID string
	now      func() time.Time
	limits   limits
}

func (*PATStore) String() string   { return "authstate-pat-store<redacted>" }
func (*PATStore) GoString() string { return "authstate-pat-store<redacted>" }

func New(config Config) (*PATStore, error) {
	source, _, err := config.Source.Open()
	if err != nil || nilInterface(source) {
		return nil, dependency.ErrUnverifiedDependency
	}
	if _, err := dependency.RequireAtomicDomain([]dependency.AtomicGroup{AtomicCredentialAudit}, config.Source); err != nil {
		return nil, err
	}
	if _, err := identity.Parse(identity.Tenant, config.TenantID); err != nil || config.Now == nil {
		return nil, ErrInvalidConfiguration
	}
	bound, err := configuredLimits(config)
	if err != nil {
		return nil, err
	}
	return &PATStore{source: source, binding: config.Source, tenantID: config.TenantID,
		objectID: "auth:" + config.TenantID, now: config.Now, limits: bound}, nil
}

func (store *PATStore) ProbeProduction(ctx context.Context, challenge dependency.ProbeChallenge) (dependency.ProbeResponse, error) {
	if store == nil || nilInterface(store.source) {
		return dependency.ProbeResponse{}, dependency.ErrUnverifiedDependency
	}
	if _, _, err := store.binding.Open(); err != nil {
		return dependency.ProbeResponse{}, err
	}
	return store.source.ProbeProduction(ctx, challenge)
}

func (store *PATStore) CreatePAT(ctx context.Context, record auth.PATRecord, event auth.PATAuditEvent) error {
	if err := store.ready(ctx); err != nil {
		return err
	}
	if len(record.Scopes) < 1 || len(record.Scopes) > 128 {
		return auth.ErrInvalidCredential
	}
	record = cloneRecord(record)
	if !validRecord(record, store.tenantID) || record.Version != 1 || record.UseCount != 0 ||
		record.RevokedAt != nil || !record.LastUsedAt.IsZero() || !matchesEvent(record, event) ||
		event.Kind != auth.PATAuditIssued || event.Scope != "" || !event.At.Equal(record.IssuedAt) {
		return auth.ErrInvalidCredential
	}
	return store.transact(ctx, true, func(state *durableState, now time.Time) (bool, error) {
		if !validNow(now) || now.Before(event.At) || !now.Before(record.ExpiresAt) {
			return false, auth.ErrInvalidCredential
		}
		for _, current := range state.records {
			if current.ID == record.ID || current.Digest == record.Digest {
				return false, auth.ErrPATConflict
			}
		}
		if len(state.records) >= store.limits.records {
			return false, ErrCapacity
		}
		state.records = append(state.records, record)
		if err := state.appendAudit(event, record.Version, now); err != nil {
			return false, err
		}
		return true, nil
	})
}

func (store *PATStore) LoadPATByDigest(ctx context.Context, digest string) (auth.PATRecord, error) {
	if !validDigest(digest) {
		return auth.PATRecord{}, auth.ErrInvalidCredential
	}
	return store.load(ctx, func(record auth.PATRecord) bool { return record.Digest == digest })
}

func (store *PATStore) LoadPATByID(ctx context.Context, id string) (auth.PATRecord, error) {
	if !validPATID(id) {
		return auth.PATRecord{}, auth.ErrInvalidCredential
	}
	return store.load(ctx, func(record auth.PATRecord) bool { return record.ID == id })
}

func (store *PATStore) load(ctx context.Context, match func(auth.PATRecord) bool) (auth.PATRecord, error) {
	if err := store.ready(ctx); err != nil {
		return auth.PATRecord{}, err
	}
	var result auth.PATRecord
	err := store.transact(ctx, false, func(state *durableState, _ time.Time) (bool, error) {
		result = auth.PATRecord{}
		for _, record := range state.records {
			if match(record) {
				result = cloneRecord(record)
				return false, nil
			}
		}
		return false, auth.ErrPATNotFound
	})
	if err != nil {
		return auth.PATRecord{}, err
	}
	return result, nil
}

func (store *PATStore) CommitPAT(ctx context.Context, id string, expectedVersion uint64, next auth.PATRecord, event auth.PATAuditEvent) error {
	if err := store.ready(ctx); err != nil {
		return err
	}
	if len(next.Scopes) < 1 || len(next.Scopes) > 128 {
		return auth.ErrInvalidCredential
	}
	next = cloneRecord(next)
	if !validPATID(id) || expectedVersion == 0 || expectedVersion >= maximumInteger ||
		!validRecord(next, store.tenantID) || next.ID != id || !matchesEvent(next, event) {
		return auth.ErrInvalidCredential
	}
	return store.transact(ctx, false, func(state *durableState, now time.Time) (bool, error) {
		for index, current := range state.records {
			if current.ID != id {
				continue
			}
			if current.Version != expectedVersion {
				return false, auth.ErrPATVersionConflict
			}
			if !validTransition(current, next, event, now) {
				return false, auth.ErrInvalidCredential
			}
			state.records[index] = next
			if err := state.appendAudit(event, next.Version, now); err != nil {
				return false, err
			}
			return true, nil
		}
		return false, auth.ErrPATNotFound
	})
}

// revokeAttempts bounds RevokePAT's retries of a whole transaction. Revocation
// is idempotent, so retrying an unavailable or ambiguous commit is safe.
// Retries back off from revokeBackoff, doubling each time (about 0.6s in all).
const (
	revokeAttempts = 8
	revokeBackoff  = 5 * time.Millisecond
)

// RevokePAT applies auth.ApplyPATRevocation to the CURRENT record inside one
// transaction, so neither concurrent use nor a stale caller version can make
// revocation lose. It never checks the growth reserve: revocation must
// succeed while record creation is refused for capacity.
func (store *PATStore) RevokePAT(ctx context.Context, id string, at time.Time) (auth.PATRecord, error) {
	if err := store.ready(ctx); err != nil {
		return auth.PATRecord{}, err
	}
	if !validPATID(id) || !validNow(at) {
		return auth.PATRecord{}, auth.ErrInvalidCredential
	}
	var result auth.PATRecord
	var err error
	for attempt := range revokeAttempts {
		if attempt > 0 {
			timer := time.NewTimer(revokeBackoff << (attempt - 1))
			select {
			case <-ctx.Done():
				timer.Stop()
				return auth.PATRecord{}, ctx.Err()
			case <-timer.C:
			}
		}
		err = store.transact(ctx, false, func(state *durableState, now time.Time) (bool, error) {
			result = auth.PATRecord{}
			for index, current := range state.records {
				if current.ID != id {
					continue
				}
				if current.RevokedAt != nil {
					result = cloneRecord(current)
					return false, nil
				}
				// A clock that stepped back behind the issue time must not
				// make a leaked token unrevocable; ApplyPATRevocation already
				// clamps to the last recorded use.
				when := at
				if when.Before(current.IssuedAt) {
					when = current.IssuedAt
				}
				next, err := auth.ApplyPATRevocation(current, when)
				if err != nil {
					return false, auth.ErrInvalidCredential
				}
				event := auth.PATAuditEvent{At: *next.RevokedAt, Kind: auth.PATAuditRevoked, PATID: current.ID, TenantID: current.TenantID, UserID: current.UserID}
				if !validRecord(next, store.tenantID) || !validTransition(current, next, event, now) {
					return false, auth.ErrInvalidCredential
				}
				state.records[index] = next
				if err := state.appendAudit(event, next.Version, now); err != nil {
					return false, err
				}
				result = cloneRecord(next)
				return true, nil
			}
			return false, auth.ErrPATNotFound
		})
		if !errors.Is(err, ErrUnavailable) || ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		return auth.PATRecord{}, err
	}
	return result, nil
}

// AuditEntry is both the immutable hash-chain row and the durable outbox row.
// Only a separately qualified delivery/checkpoint service can acknowledge or
// export it. Reading this outbox never removes it or advances credential state.
type AuditEntry struct {
	Sequence          uint64
	PreviousDigest    string
	Digest            string
	CredentialVersion uint64
	CommittedAt       time.Time
	Event             auth.PATAuditEvent
}

func (AuditEntry) String() string   { return "authstate-audit-entry<redacted>" }
func (AuditEntry) GoString() string { return "authstate-audit-entry<redacted>" }

// AuditPage is one bounded read of the retained chain. A page never spans a
// sealed segment boundary, so it may hold fewer than the requested entries;
// callers continue from the last returned Sequence until HeadSequence.
type AuditPage struct {
	TenantID     string
	ObjectID     string
	Entries      []AuditEntry
	HeadSequence uint64
	HeadDigest   string
	Retained     AuditAnchor
}

// ReadAudit returns rows after afterSequence. afterSequence below the
// retention floor fails with ErrAuditTruncated.
func (store *PATStore) ReadAudit(ctx context.Context, afterSequence uint64, limit uint32) (AuditPage, error) {
	if err := store.ready(ctx); err != nil {
		return AuditPage{}, err
	}
	if afterSequence > maximumInteger || limit < 1 || limit > 1024 {
		return AuditPage{}, ErrInvalidRequest
	}
	var result AuditPage
	err := store.transactWith(ctx, false, func(tx celld.Transaction, state *durableState, _ time.Time) (bool, error) {
		chain := state.chain
		if afterSequence > chain.headSequence {
			return false, ErrInvalidRequest
		}
		if afterSequence < chain.retainedSequence {
			return false, ErrAuditTruncated
		}
		result = AuditPage{TenantID: store.tenantID, ObjectID: store.objectID, HeadSequence: chain.headSequence, HeadDigest: chain.headDigest,
			Retained: AuditAnchor{Sequence: chain.retainedSequence, Digest: chain.retainedDigest}}
		if afterSequence >= chain.sealedSequence {
			start := afterSequence - chain.sealedSequence
			end := min(uint64(len(state.audit)), start+uint64(limit))
			result.Entries = append([]AuditEntry(nil), state.audit[start:end]...)
			return false, nil
		}
		index := afterSequence / chain.segmentEntries
		segment, err := chain.readSegment(tx, store.objectID, store.tenantID, patAuditDomain, index)
		if err != nil {
			return false, err
		}
		start := afterSequence - index*chain.segmentEntries
		end := min(chain.segmentEntries, start+uint64(limit))
		for _, raw := range segment.entries[start:end] {
			entry, err := parseAudit(raw)
			if err != nil {
				return false, err
			}
			result.Entries = append(result.Entries, entry)
		}
		return false, nil
	})
	if err != nil {
		return AuditPage{}, err
	}
	return result, nil
}

func (store *PATStore) ready(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if store == nil || nilInterface(store.source) {
		return dependency.ErrUnverifiedDependency
	}
	if _, _, err := store.binding.Open(); err != nil {
		return dependency.ErrUnverifiedDependency
	}
	return nil
}

func (store *PATStore) transact(ctx context.Context, growth bool, apply func(*durableState, time.Time) (bool, error)) error {
	return store.transactWith(ctx, growth, func(_ celld.Transaction, state *durableState, now time.Time) (bool, error) {
		return apply(state, now)
	})
}

// transactWith runs apply on the decoded object. A changed state seals a full
// audit tail into its segment receipt in the same transaction. A growth
// operation (record creation) must leave growthReserve free, so use and
// revocation of existing records can never be refused for state capacity.
func (store *PATStore) transactWith(ctx context.Context, growth bool, apply func(celld.Transaction, *durableState, time.Time) (bool, error)) error {
	// A storage may re-invoke the callback (celldbridge does after a receipt
	// read hits a snapshot conflict). Only the last invocation produced the
	// commit, so only it must have completed.
	started, complete := 0, false
	token, err := store.source.Transaction(ctx, store.objectID, func(transaction celld.Transaction) error {
		started++
		complete = false
		if nilInterface(transaction) {
			return ErrUnavailable
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		bytes, err := transaction.ReadState()
		if err != nil {
			return safeError(ctx, err)
		}
		state, err := decodeState(bytes, store.tenantID, store.limits)
		if err != nil {
			return err
		}
		changed, err := apply(transaction, state, state.chain.clampNow(store.now().UTC()))
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if changed {
			if err := state.sealIfFull(transaction, store.objectID); err != nil {
				return safeError(ctx, err)
			}
			bytes, err := encodeState(state, store.limits)
			if err != nil {
				return err
			}
			if growth && len(bytes)+growthReserve(store.limits, len(state.records)) > store.limits.stateBytes {
				return ErrCapacity
			}
			if err := transaction.WriteState(bytes); err != nil {
				return safeError(ctx, err)
			}
		}
		complete = true
		return nil
	})
	if err != nil {
		return safeError(ctx, err)
	}
	if started == 0 || !complete || token.ObjectID != store.objectID || token.Revision == 0 {
		return ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := store.source.DurabilityBarrier(ctx, token); err != nil {
		return safeError(ctx, err)
	}
	// The commit is durable past the barrier. A context that ended meanwhile
	// must not report it as failed: an issued PAT would be stored while its
	// caller discarded the only copy of the plaintext token.
	return nil
}

func safeError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	// Return the sentinel, never an arbitrary backend error wrapping that
	// sentinel with native diagnostics, bearer material or credential digests.
	for _, safe := range []error{auth.ErrInvalidCredential, auth.ErrPATConflict, auth.ErrPATNotFound,
		auth.ErrPATVersionConflict, ErrCorruptState, ErrCapacity, ErrInvalidRequest, ErrAuditTruncated, ErrUnsupportedSchema} {
		if errors.Is(err, safe) {
			return safe
		}
	}
	return ErrUnavailable
}

func nilInterface(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}

var _ auth.PATStore = (*PATStore)(nil)
var _ dependency.ProductionProbe = (*PATStore)(nil)
