package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"sync"
	"time"
)

var (
	ErrPATNotFound        = errors.New("PAT not found")
	ErrPATConflict        = errors.New("PAT already exists")
	ErrPATVersionConflict = errors.New("PAT version conflict")
	ErrPATStoreContended  = errors.New("PAT store remained contended")
)

type PATAuditKind string

const (
	PATAuditIssued  PATAuditKind = "issued"
	PATAuditUsed    PATAuditKind = "used"
	PATAuditRevoked PATAuditKind = "revoked"
)

type PATAuditEvent struct {
	At       time.Time
	Kind     PATAuditKind
	PATID    string
	TenantID string
	UserID   string
	Scope    string
}

type PATStore interface {
	// CreatePAT atomically creates record and appends event to a durable audit
	// outbox. It must leave neither mutation behind when either write fails.
	CreatePAT(context.Context, PATRecord, PATAuditEvent) error
	LoadPATByDigest(context.Context, string) (PATRecord, error)
	LoadPATByID(context.Context, string) (PATRecord, error)
	// CommitPAT atomically compares the current version, writes next, and
	// appends event to a durable audit outbox.
	CommitPAT(context.Context, string, uint64, PATRecord, PATAuditEvent) error
	// RevokePAT atomically applies ApplyPATRevocation(current, at) to the
	// CURRENT record with this ID and appends the revocation event, without a
	// caller version, retrying internally on concurrent modification. An
	// already revoked record is returned unchanged. A store must not refuse it
	// for capacity reserved for record creation.
	RevokePAT(context.Context, string, time.Time) (PATRecord, error)
	// ListPATsForUser returns every stored record of this user, revoked and
	// expired ones included, in no particular order. A user without records
	// is an empty result, not ErrPATNotFound.
	ListPATsForUser(context.Context, string) ([]PATRecord, error)
}

// DefaultPATUseAuditInterval is the PATServiceConfig.UseAuditInterval used
// when the field is zero.
const DefaultPATUseAuditInterval = 5 * time.Minute

const maximumPATUseAuditInterval = 24 * time.Hour

// PATServiceConfig configures PAT issue, authentication and revocation.
//
// UseAuditInterval bounds how often successful use is made durable. A use
// commits LastUsedAt, UseCount and a "used" audit row through CommitPAT when
// it is the first use of the PAT, when it comes at least UseAuditInterval
// after the last recorded use, or when this service has not recorded a use of
// the same scope within UseAuditInterval. Other successful uses are verified
// against the current durable record but write nothing.
//
// Every scope a PAT is used with therefore has a "used" row naming it at most
// UseAuditInterval before each of its uses: a use of one scope never hides a
// later use of another. Which scopes were recorded is kept in process memory
// only, so a restarted or second service records a scope once more. UseCount
// counts recorded uses, LastUsedAt is accurate to within the interval, and
// the time of unrecorded uses is not audited. Zero selects
// DefaultPATUseAuditInterval.
type PATServiceConfig struct {
	Store             PATStore
	Entropy           io.Reader
	Now               func() time.Time
	MaximumCASRetries uint32
	UseAuditInterval  time.Duration
}

type PATService struct {
	store             PATStore
	entropy           io.Reader
	now               func() time.Time
	maximumCASRetries uint32
	useAuditInterval  time.Duration
	entropyMu         sync.Mutex
	recordedMu        sync.Mutex
	recorded          map[patScopeKey]time.Time
	// recordLocks serializes the decision to record a use and its commit per
	// (PAT, scope) stripe. Without it a request could load the record another
	// request had just committed, before that request marked the scope as
	// recorded, and write a second use for the same window.
	recordLocks [patRecordLockStripes]sync.Mutex
}

const patRecordLockStripes = 64

func (service *PATService) recordLock(patID, scope string) *sync.Mutex {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(patID))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(scope))
	return &service.recordLocks[hash.Sum32()%patRecordLockStripes]
}

// patScopeKey names one scope of one PAT in the recorded-use memory.
type patScopeKey struct{ patID, scope string }

// maximumRecordedScopes bounds the recorded-use memory. Dropping it is safe:
// the next use of each scope is recorded again.
const maximumRecordedScopes = 65_536

type PATPrincipal struct {
	TenantID string
	UserID   string
	PATID    string
}

func NewPATService(config PATServiceConfig) (*PATService, error) {
	if config.Store == nil || config.Now == nil {
		return nil, errors.New("PAT store and clock are required")
	}
	if config.MaximumCASRetries == 0 || config.MaximumCASRetries > 256 {
		return nil, errors.New("maximum PAT CAS retries must be between 1 and 256")
	}
	interval := config.UseAuditInterval
	if interval == 0 {
		interval = DefaultPATUseAuditInterval
	}
	if interval < 0 || interval > maximumPATUseAuditInterval {
		return nil, errors.New("PAT use audit interval is outside the supported range")
	}
	entropy := config.Entropy
	if entropy == nil {
		entropy = rand.Reader
	}
	return &PATService{
		store:             config.Store,
		entropy:           entropy,
		now:               config.Now,
		maximumCASRetries: config.MaximumCASRetries,
		useAuditInterval:  interval,
		recorded:          make(map[patScopeKey]time.Time),
	}, nil
}

// scopeRecorded reports whether this service recorded a use of scope by the
// PAT less than the audit interval before now.
func (service *PATService) scopeRecorded(patID, scope string, now time.Time) bool {
	service.recordedMu.Lock()
	defer service.recordedMu.Unlock()
	at, found := service.recorded[patScopeKey{patID, scope}]
	return found && now.Sub(at) < service.useAuditInterval
}

func (service *PATService) markScopeRecorded(patID, scope string, now time.Time) {
	service.recordedMu.Lock()
	defer service.recordedMu.Unlock()
	if len(service.recorded) >= maximumRecordedScopes {
		for key, at := range service.recorded {
			if now.Sub(at) >= service.useAuditInterval {
				delete(service.recorded, key)
			}
		}
		if len(service.recorded) >= maximumRecordedScopes {
			clear(service.recorded)
		}
	}
	service.recorded[patScopeKey{patID, scope}] = now
}

func (service *PATService) Issue(
	ctx context.Context,
	tenantID string,
	userID string,
	scopes []string,
	lifetime time.Duration,
) (string, PATRecord, error) {
	if ctx == nil {
		return "", PATRecord{}, errors.New("PAT context is required")
	}
	if lifetime <= 0 || lifetime > maximumPATLifetime {
		return "", PATRecord{}, errors.New("PAT lifetime is outside the supported range")
	}
	issuedAt := service.now().UTC()
	for range service.maximumCASRetries {
		service.entropyMu.Lock()
		plaintext, record, err := issuePAT(
			service.entropy,
			tenantID,
			userID,
			scopes,
			issuedAt,
			issuedAt.Add(lifetime),
		)
		service.entropyMu.Unlock()
		if err != nil {
			return "", PATRecord{}, err
		}
		event := PATAuditEvent{
			At:       issuedAt,
			Kind:     PATAuditIssued,
			PATID:    record.ID,
			TenantID: record.TenantID,
			UserID:   record.UserID,
		}
		if err := service.store.CreatePAT(ctx, record, event); err != nil {
			if errors.Is(err, ErrPATConflict) {
				continue
			}
			return "", PATRecord{}, fmt.Errorf("store issued PAT: %w", err)
		}
		return plaintext, clonePATRecord(record), nil
	}
	return "", PATRecord{}, ErrPATStoreContended
}

func (service *PATService) Authenticate(
	ctx context.Context,
	plaintext string,
	requiredScope string,
) (PATPrincipal, error) {
	if ctx == nil {
		return PATPrincipal{}, errors.New("PAT context is required")
	}
	digest, err := parsePATPlaintext(plaintext)
	if err != nil {
		return PATPrincipal{}, ErrInvalidCredential
	}
	digestText := "sha256:" + hex.EncodeToString(digest[:])
	for range service.maximumCASRetries {
		record, err := service.store.LoadPATByDigest(ctx, digestText)
		if err != nil {
			if errors.Is(err, ErrPATNotFound) {
				return PATPrincipal{}, ErrInvalidCredential
			}
			return PATPrincipal{}, fmt.Errorf("load PAT: %w", err)
		}
		now := patUseTime(record, service.now())
		if err := verifyPATSnapshot(plaintext, record, requiredScope, now); err != nil {
			return PATPrincipal{}, err
		}
		principal := PATPrincipal{
			TenantID: record.TenantID,
			UserID:   record.UserID,
			PATID:    record.ID,
		}
		if record.UseCount > 0 && now.Sub(record.LastUsedAt) < service.useAuditInterval &&
			service.scopeRecorded(record.ID, requiredScope, now) {
			// Verified against the current durable record; this use falls in
			// the window of the last recorded use, and a use of this scope
			// was recorded within the interval, so it is not written.
			return principal, nil
		}
		if record.Version == math.MaxUint64 || record.UseCount == math.MaxUint64 {
			return PATPrincipal{}, ErrInvalidCredential
		}
		lock := service.recordLock(record.ID, requiredScope)
		lock.Lock()
		if service.scopeRecorded(record.ID, requiredScope, now) {
			// Another request of this service committed a use of this scope
			// while this one waited for the lock; that use covers this one.
			lock.Unlock()
			return principal, nil
		}
		next := clonePATRecord(record)
		next.LastUsedAt = now
		next.UseCount++
		next.Version++
		event := PATAuditEvent{
			At:       now,
			Kind:     PATAuditUsed,
			PATID:    record.ID,
			TenantID: record.TenantID,
			UserID:   record.UserID,
			Scope:    requiredScope,
		}
		err = service.store.CommitPAT(ctx, record.ID, record.Version, next, event)
		if err == nil {
			service.markScopeRecorded(record.ID, requiredScope, now)
		}
		lock.Unlock()
		if err != nil {
			if errors.Is(err, ErrPATVersionConflict) {
				continue
			}
			return PATPrincipal{}, fmt.Errorf("commit PAT use: %w", err)
		}
		return principal, nil
	}
	return PATPrincipal{}, ErrPATStoreContended
}

// Revoke revokes the PAT with this ID whatever its current version, so a PAT
// in continuous use can still be revoked. Revoking a revoked PAT returns its
// stored record (lost-response replay).
func (service *PATService) Revoke(ctx context.Context, patID string) (PATRecord, error) {
	if ctx == nil {
		return PATRecord{}, errors.New("PAT context is required")
	}
	if err := validateBoundedText(patID); err != nil {
		return PATRecord{}, ErrInvalidCredential
	}
	record, err := service.store.RevokePAT(ctx, patID, service.now().UTC())
	if err != nil {
		return PATRecord{}, err
	}
	if err := validatePATRecord(record); err != nil || record.ID != patID || record.RevokedAt == nil {
		return PATRecord{}, ErrInvalidCredential
	}
	return clonePATRecord(record), nil
}
