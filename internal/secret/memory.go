package secret

import (
	"context"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/hancomac/circulusd/internal/identity"
)

// MemoryStore is a race-safe, volatile contract reference. Capabilities reports
// Durable=false, so NewService rejects it unless a test-only wrapper explicitly
// supplies the durability claim. Production adapters must persist the same
// expected-version, admission, recovery, and tombstone transactions.
type MemoryStore struct {
	mu                  sync.RWMutex
	records             map[string]Record
	leases              map[string]UseLease
	leasesByKey         map[string]map[string]struct{}
	heldUntilByLease    map[string]time.Time
	markedByLease       map[string]struct{}
	recoveryByLease     map[string]UseRecoveryBinding
	leaseByRecoveryID   map[string]string
	completedRecoveries map[string]UseRecoveryBinding
	acquiredByLease     map[string]bool
	// revoking holds, per record, the version whose deactivation was refused
	// while leases fenced it. New uses of that version are refused until the
	// record is replaced.
	revoking            map[string]uint64
	now                 func() time.Time
	cloneRecordForWrite func(Record) Record
}

func NewMemoryStore() *MemoryStore {
	return NewMemoryStoreWithClock(time.Now)
}

func NewMemoryStoreWithClock(now func() time.Time) *MemoryStore {
	if now == nil {
		now = time.Now
	}
	return &MemoryStore{
		records: make(map[string]Record), leases: make(map[string]UseLease),
		leasesByKey:         make(map[string]map[string]struct{}),
		heldUntilByLease:    make(map[string]time.Time),
		markedByLease:       make(map[string]struct{}),
		recoveryByLease:     make(map[string]UseRecoveryBinding),
		leaseByRecoveryID:   make(map[string]string),
		completedRecoveries: make(map[string]UseRecoveryBinding),
		acquiredByLease:     make(map[string]bool),
		revoking:            make(map[string]uint64),
		now:                 now,
		cloneRecordForWrite: cloneRecord,
	}
}

func (*MemoryStore) Capabilities() StoreCapabilities {
	return StoreCapabilities{
		AtomicUseRecovery: true, AtomicPreparedUse: true, BoundedRecoveryEnumeration: true,
	}
}

func (store *MemoryStore) Get(ctx context.Context, tenantID string, secretID string) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	store.mu.RLock()
	if err := ctx.Err(); err != nil {
		store.mu.RUnlock()
		return Record{}, err
	}
	record, found := store.records[tenantID+"\x00"+secretID]
	if !found {
		store.mu.RUnlock()
		return Record{}, ErrSecretNotFound
	}
	copy := cloneRecord(record)
	store.mu.RUnlock()
	return copy, nil
}

func (store *MemoryStore) CompareAndSwap(ctx context.Context, expectedVersion uint64, next Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateRecord(next, maximumDefaultSecretBytes); err != nil {
		return err
	}
	cloneForWrite := store.cloneRecordForWrite
	if cloneForWrite == nil {
		cloneForWrite = cloneRecord
	}
	nextCopy := cloneForWrite(next)
	storeOwnsCopy := false
	defer func() {
		if !storeOwnsCopy {
			clear(nextCopy.Value)
		}
	}()
	if !nextCopy.Active {
		clear(nextCopy.Value)
		nextCopy.Value = nil
	}
	key := next.TenantID + "\x00" + next.SecretID
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	current, found := store.records[key]
	if !found {
		if expectedVersion != 0 || next.Version != 1 {
			return ErrStoreConflict
		}
	} else if current.Version != expectedVersion || expectedVersion == math.MaxUint64 || next.Version != expectedVersion+1 {
		return ErrStoreConflict
	}
	if fencing := store.rotationFencesLocked(key, store.now().Round(0).UTC()); fencing != 0 {
		if !nextCopy.Active {
			// Uses that overlap would otherwise keep a revocation waiting for
			// ever. From here on only the leases that already exist can delay it.
			store.revoking[key] = expectedVersion
			return fmt.Errorf("%w: revocation pending while %d use lease(s) fence the current version", ErrStoreInUse, fencing)
		}
		return fmt.Errorf("%w: rotation refused while %d use lease(s) fence the current version", ErrStoreInUse, fencing)
	}
	if found {
		clear(current.Value)
	}
	delete(store.revoking, key)
	store.records[key] = nextCopy
	storeOwnsCopy = true
	return nil
}

func (store *MemoryStore) BeginUse(
	ctx context.Context,
	request BeginUseRequest,
) (Record, UseLease, error) {
	return store.beginUse(ctx, request, true)
}

func (store *MemoryStore) ReserveUse(ctx context.Context, request ReserveUseRequest) (UseLease, error) {
	_, lease, err := store.beginUse(ctx, request, false)
	return lease, err
}

func (store *MemoryStore) beginUse(
	ctx context.Context,
	request BeginUseRequest,
	acquire bool,
) (Record, UseLease, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, UseLease{}, err
	}
	if request.Recovery.TenantID != request.TenantID ||
		request.Recovery.SecretID != request.SecretID ||
		request.Recovery.SecretVersion != request.ExpectedVersion ||
		validateRecoveryBinding(request.Recovery) != nil {
		return Record{}, UseLease{}, ErrUseLeaseInvalid
	}
	leaseID, err := identity.New(identity.Lease)
	if err != nil {
		return Record{}, UseLease{}, ErrStoreConflict
	}
	key := request.TenantID + "\x00" + request.SecretID
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Record{}, UseLease{}, err
	}
	now := store.now().Round(0).UTC()
	if !admissionMatchesRecovery(
		request.Admission, request.Recovery, request.TenantID, request.SecretID, now,
	) {
		return Record{}, UseLease{}, ErrAccessDenied
	}
	if leaseID, active := store.leaseByRecoveryID[request.Recovery.RecoveryID]; active {
		if bound := store.recoveryByLease[leaseID]; bound == request.Recovery {
			return Record{}, UseLease{}, ErrStoreInUse
		}
		return Record{}, UseLease{}, ErrUseLeaseInvalid
	}
	if _, completed := store.completedRecoveries[request.Recovery.RecoveryID]; completed {
		return Record{}, UseLease{}, ErrUseLeaseInvalid
	}
	record, found := store.records[key]
	if !found || !record.Active || record.Version != request.ExpectedVersion {
		return Record{}, UseLease{}, ErrSecretNotFound
	}
	if request.Admission.Authorization.Exposure != record.Exposure ||
		request.Admission.Authorization.Endpoint != record.Endpoint ||
		request.Admission.Authorization.Audience != record.Audience ||
		request.Recovery.DestroySandboxAfterUse != record.DestroySandboxAfterUse {
		return Record{}, UseLease{}, ErrAccessDenied
	}
	// Uses of one version run concurrently; only rotation is exclusive. Sandbox
	// exposures stay exclusive per invocation, so one invocation never receives
	// a second injection while an earlier one is uncontained.
	if request.Recovery.InvocationID != "" && store.invocationActiveLocked(key, request.Recovery.InvocationID) {
		return Record{}, UseLease{}, ErrStoreInUse
	}
	if store.revokingLocked(key, record.Version) {
		return Record{}, UseLease{}, ErrSecretNotFound
	}
	lease := UseLease{
		LeaseID: leaseID.String(), TenantID: request.TenantID, SecretID: request.SecretID,
		Version: request.ExpectedVersion,
	}
	if _, collision := store.leases[lease.LeaseID]; collision {
		return Record{}, UseLease{}, ErrStoreConflict
	}
	store.leases[lease.LeaseID] = lease
	if store.leasesByKey[key] == nil {
		store.leasesByKey[key] = make(map[string]struct{})
	}
	store.leasesByKey[key][lease.LeaseID] = struct{}{}
	recovery := request.Recovery
	store.recoveryByLease[lease.LeaseID] = recovery
	store.leaseByRecoveryID[recovery.RecoveryID] = lease.LeaseID
	store.acquiredByLease[lease.LeaseID] = acquire
	if !acquire {
		return Record{}, lease, nil
	}
	return cloneRecord(record), lease, nil
}

func (store *MemoryStore) AcquireReservedUse(
	ctx context.Context,
	request AcquireReservedUseRequest,
) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	if request.Recovery.TenantID != request.TenantID ||
		request.Recovery.SecretID != request.SecretID ||
		request.Recovery.SecretVersion != request.ExpectedVersion ||
		validateRecoveryBinding(request.Recovery) != nil {
		return Record{}, ErrUseLeaseInvalid
	}
	key := request.TenantID + "\x00" + request.SecretID
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	now := store.now().Round(0).UTC()
	if !admissionMatchesRecovery(
		request.Admission, request.Recovery, request.TenantID, request.SecretID, now,
	) {
		return Record{}, ErrAccessDenied
	}
	current, found := store.leases[request.Lease.LeaseID]
	if !found || current != request.Lease || current.TenantID != request.TenantID ||
		current.SecretID != request.SecretID || current.Version != request.ExpectedVersion {
		return Record{}, ErrUseLeaseInvalid
	}
	if bound, found := store.recoveryByLease[request.Lease.LeaseID]; !found || bound != request.Recovery ||
		store.leaseByRecoveryID[request.Recovery.RecoveryID] != request.Lease.LeaseID {
		return Record{}, ErrUseLeaseInvalid
	}
	if store.acquiredByLease[request.Lease.LeaseID] {
		return Record{}, ErrStoreInUse
	}
	record, found := store.records[key]
	if !found || !record.Active || record.Version != request.ExpectedVersion || store.revokingLocked(key, record.Version) {
		return Record{}, ErrSecretNotFound
	}
	if request.Admission.Authorization.Exposure != record.Exposure ||
		request.Admission.Authorization.Endpoint != record.Endpoint ||
		request.Admission.Authorization.Audience != record.Audience ||
		request.Recovery.DestroySandboxAfterUse != record.DestroySandboxAfterUse {
		return Record{}, ErrAccessDenied
	}
	store.acquiredByLease[request.Lease.LeaseID] = true
	return cloneRecord(record), nil
}

func admissionMatchesRecovery(
	admission UseAdmissionPermit,
	recovery UseRecoveryBinding,
	tenantID string,
	secretID string,
	now time.Time,
) bool {
	access := admission.Authorization.Access
	return validateUseAdmission(admission, now) == nil && access.TenantID == tenantID &&
		admission.Authorization.SecretID == secretID && access.TenantID == recovery.TenantID &&
		access.SubjectID == recovery.SubjectID && access.SessionID == recovery.SessionID &&
		access.WorkspaceID == recovery.WorkspaceID && access.TurnID == recovery.TurnID &&
		access.RuntimeRevision == recovery.RuntimeRevision &&
		access.TurnLeaseGeneration == recovery.TurnLeaseGeneration &&
		access.PlacementGeneration == recovery.PlacementGeneration &&
		access.SandboxGeneration == recovery.SandboxGeneration &&
		access.AuthorizationGeneration == recovery.AuthorizationGeneration &&
		access.Permission == recovery.Permission && access.ServiceBinding == recovery.ServiceBinding &&
		access.AuthorityExpiresAt.Equal(recovery.AuthorityExpiresAt) &&
		admission.Authorization.SecretID == recovery.SecretID &&
		admission.Authorization.Exposure == recovery.Exposure &&
		admission.Authorization.Endpoint == recovery.Endpoint &&
		admission.Authorization.Audience == recovery.Audience &&
		admission.Authorization.InvocationID == recovery.InvocationID
}

func (store *MemoryStore) EndUse(ctx context.Context, lease UseLease) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	current, found := store.leases[lease.LeaseID]
	if !found || current != lease {
		return ErrUseLeaseInvalid
	}
	if recovery, found := store.recoveryByLease[lease.LeaseID]; found {
		store.completedRecoveries[recovery.RecoveryID] = recovery
	}
	store.removeLeaseLocked(lease)
	return nil
}

// HoldUseForRecovery turns an active lease whose external outcome is
// uncertain into a recovery hold. The binding stays pending for reconciliation
// and keeps fencing rotation of its version until HoldUntil; it never blocks
// other uses. Repeating the exact hold is idempotent.
func (store *MemoryStore) HoldUseForRecovery(ctx context.Context, hold UseRecoveryHold) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if validateRecoveryBinding(hold.Recovery) != nil || hold.HoldUntil.IsZero() ||
		hold.HoldUntil != hold.HoldUntil.Round(0).UTC() || hold.HoldUntil.After(hold.Recovery.AuthorityExpiresAt) ||
		hold.Lease.TenantID != hold.Recovery.TenantID || hold.Lease.SecretID != hold.Recovery.SecretID ||
		hold.Lease.Version != hold.Recovery.SecretVersion {
		return ErrUseLeaseInvalid
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	current, found := store.leases[hold.Lease.LeaseID]
	if !found || current != hold.Lease {
		return ErrUseLeaseInvalid
	}
	if bound, found := store.recoveryByLease[hold.Lease.LeaseID]; !found || bound != hold.Recovery ||
		store.leaseByRecoveryID[hold.Recovery.RecoveryID] != hold.Lease.LeaseID {
		return ErrUseLeaseInvalid
	}
	if existing, held := store.heldUntilByLease[hold.Lease.LeaseID]; held {
		if existing.Equal(hold.HoldUntil) {
			return nil
		}
		return ErrUseLeaseInvalid
	}
	store.heldUntilByLease[hold.Lease.LeaseID] = hold.HoldUntil
	return nil
}

// MarkUseForRecovery records that an active lease was knowingly left without
// a confirmed end, so it is enumerated as pending at once. Unlike a hold it
// keeps fencing rotation until the recovery completes. Repeating it is
// idempotent.
func (store *MemoryStore) MarkUseForRecovery(ctx context.Context, lease UseLease, recovery UseRecoveryBinding) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if validateRecoveryBinding(recovery) != nil || lease.TenantID != recovery.TenantID ||
		lease.SecretID != recovery.SecretID || lease.Version != recovery.SecretVersion {
		return ErrUseLeaseInvalid
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	current, found := store.leases[lease.LeaseID]
	if !found || current != lease {
		return ErrUseLeaseInvalid
	}
	if bound, found := store.recoveryByLease[lease.LeaseID]; !found || bound != recovery ||
		store.leaseByRecoveryID[recovery.RecoveryID] != lease.LeaseID {
		return ErrUseLeaseInvalid
	}
	store.markedByLease[lease.LeaseID] = struct{}{}
	return nil
}

// rotationFencesLocked counts leases that still forbid replacing the record:
// every in-flight use, and every recovery hold that has not yet expired.
func (store *MemoryStore) rotationFencesLocked(key string, now time.Time) int {
	fencing := 0
	for leaseID := range store.leasesByKey[key] {
		if heldUntil, held := store.heldUntilByLease[leaseID]; held && !now.Before(heldUntil) {
			continue
		}
		fencing++
	}
	return fencing
}

func (store *MemoryStore) revokingLocked(key string, version uint64) bool {
	revoking, pending := store.revoking[key]
	return pending && revoking == version
}

func (store *MemoryStore) invocationActiveLocked(key string, invocationID string) bool {
	for leaseID := range store.leasesByKey[key] {
		if store.recoveryByLease[leaseID].InvocationID == invocationID {
			return true
		}
	}
	return false
}

func (store *MemoryStore) removeLeaseLocked(lease UseLease) {
	key := lease.TenantID + "\x00" + lease.SecretID
	if recovery, found := store.recoveryByLease[lease.LeaseID]; found {
		delete(store.leaseByRecoveryID, recovery.RecoveryID)
	}
	delete(store.leases, lease.LeaseID)
	delete(store.acquiredByLease, lease.LeaseID)
	delete(store.recoveryByLease, lease.LeaseID)
	delete(store.heldUntilByLease, lease.LeaseID)
	delete(store.markedByLease, lease.LeaseID)
	delete(store.leasesByKey[key], lease.LeaseID)
	if len(store.leasesByKey[key]) == 0 {
		delete(store.leasesByKey, key)
	}
}

func (store *MemoryStore) ValidateUseRecovery(ctx context.Context, recovery UseRecoveryBinding) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if validateRecoveryBinding(recovery) != nil {
		return ErrUseLeaseInvalid
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if completed, found := store.completedRecoveries[recovery.RecoveryID]; found {
		if completed == recovery {
			return nil
		}
		return ErrUseLeaseInvalid
	}
	leaseID, found := store.leaseByRecoveryID[recovery.RecoveryID]
	if !found {
		return ErrUseLeaseInvalid
	}
	if bound, active := store.recoveryByLease[leaseID]; !active || bound != recovery {
		return ErrUseLeaseInvalid
	}
	if _, active := store.leases[leaseID]; !active {
		return ErrUseLeaseInvalid
	}
	return nil
}

func (store *MemoryStore) CompleteUseRecovery(ctx context.Context, recovery UseRecoveryBinding) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if validateRecoveryBinding(recovery) != nil {
		return ErrUseLeaseInvalid
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if completed, found := store.completedRecoveries[recovery.RecoveryID]; found {
		if completed == recovery {
			return nil
		}
		return ErrUseLeaseInvalid
	}
	leaseID, found := store.leaseByRecoveryID[recovery.RecoveryID]
	if !found {
		return ErrUseLeaseInvalid
	}
	if bound, active := store.recoveryByLease[leaseID]; !active || bound != recovery {
		return ErrUseLeaseInvalid
	}
	lease, active := store.leases[leaseID]
	if !active || lease.TenantID != recovery.TenantID || lease.SecretID != recovery.SecretID ||
		lease.Version != recovery.SecretVersion {
		return ErrUseLeaseInvalid
	}
	store.removeLeaseLocked(lease)
	store.completedRecoveries[recovery.RecoveryID] = recovery
	return nil
}

func (store *MemoryStore) ListPendingUseRecoveries(
	ctx context.Context,
	query PendingUseRecoveryQuery,
) (PendingUseRecoveryPage, error) {
	if err := ctx.Err(); err != nil {
		return PendingUseRecoveryPage{}, err
	}
	if _, err := identity.Parse(identity.Tenant, query.TenantID); err != nil || query.Limit < 1 || query.Limit > 1000 {
		return PendingUseRecoveryPage{}, ErrInvalidRequest
	}
	if query.AfterRecoveryID != "" {
		if _, err := identity.Parse(identity.Operation, query.AfterRecoveryID); err != nil {
			return PendingUseRecoveryPage{}, ErrInvalidRequest
		}
	}
	store.mu.RLock()
	if err := ctx.Err(); err != nil {
		store.mu.RUnlock()
		return PendingUseRecoveryPage{}, err
	}
	now := store.now().Round(0).UTC()
	recoveries := make([]UseRecoveryBinding, 0, query.Limit+1)
	for leaseID, recovery := range store.recoveryByLease {
		// A lease that was neither held nor marked and whose authority is still
		// valid may belong to a running use. Reconciling it would release the
		// fence under a live dispatch or quarantine a healthy sandbox.
		_, held := store.heldUntilByLease[leaseID]
		_, marked := store.markedByLease[leaseID]
		if !held && !marked && now.Before(recovery.AuthorityExpiresAt) {
			continue
		}
		if recovery.TenantID == query.TenantID && recovery.RecoveryID > query.AfterRecoveryID {
			recoveries = append(recoveries, recovery)
			sort.Slice(recoveries, func(left int, right int) bool {
				return recoveries[left].RecoveryID < recoveries[right].RecoveryID
			})
			if len(recoveries) > query.Limit+1 {
				recoveries = recoveries[:query.Limit+1]
			}
		}
	}
	store.mu.RUnlock()
	page := PendingUseRecoveryPage{}
	if len(recoveries) > query.Limit {
		page.Recoveries = append([]UseRecoveryBinding(nil), recoveries[:query.Limit]...)
		page.NextAfterRecoveryID = page.Recoveries[len(page.Recoveries)-1].RecoveryID
		return page, nil
	}
	page.Recoveries = append([]UseRecoveryBinding(nil), recoveries...)
	return page, nil
}

func validateRecoveryBinding(recovery UseRecoveryBinding) error {
	if _, err := identity.Parse(identity.Tenant, recovery.TenantID); err != nil ||
		validateSecretID(recovery.SecretID) != nil || recovery.SecretVersion == 0 ||
		!validExposure(recovery.Exposure) {
		return ErrUseLeaseInvalid
	}
	if _, err := identity.Parse(identity.Subject, recovery.SubjectID); err != nil {
		return ErrUseLeaseInvalid
	}
	if _, err := identity.Parse(identity.Session, recovery.SessionID); err != nil {
		return ErrUseLeaseInvalid
	}
	if _, err := identity.Parse(identity.Workspace, recovery.WorkspaceID); err != nil {
		return ErrUseLeaseInvalid
	}
	if _, err := identity.Parse(identity.Turn, recovery.TurnID); err != nil {
		return ErrUseLeaseInvalid
	}
	if _, err := identity.Parse(identity.RuntimeRevision, recovery.RuntimeRevision); err != nil {
		return ErrUseLeaseInvalid
	}
	for _, generation := range []uint64{
		recovery.TurnLeaseGeneration, recovery.PlacementGeneration, recovery.SandboxGeneration,
		recovery.AuthorizationGeneration,
	} {
		if generation == 0 || generation > maximumSharedGeneration {
			return ErrUseLeaseInvalid
		}
	}
	if validateBoundedText(recovery.Permission, false) != nil ||
		validateBoundedText(recovery.ServiceBinding, false) != nil || recovery.AuthorityExpiresAt.IsZero() ||
		recovery.AuthorityExpiresAt != recovery.AuthorityExpiresAt.Round(0).UTC() {
		return ErrUseLeaseInvalid
	}
	if _, err := identity.Parse(identity.Operation, recovery.RecoveryID); err != nil {
		return ErrUseLeaseInvalid
	}
	switch recovery.Exposure {
	case ExposureSandboxEnv, ExposureSandboxFile:
		if _, err := identity.Parse(identity.Invocation, recovery.InvocationID); err != nil ||
			!digestPattern.MatchString(recovery.ResolvedCacheKey) || recovery.Endpoint != "" || recovery.Audience != "" {
			return ErrUseLeaseInvalid
		}
	case ExposureProxyOnly, ExposureGatewayHeader, ExposureShortLivedToken:
		if recovery.DestroySandboxAfterUse || recovery.InvocationID != "" || recovery.ResolvedCacheKey != "" ||
			validateEndpoint(recovery.Endpoint) != nil || validateBoundedText(recovery.Audience, false) != nil {
			return ErrUseLeaseInvalid
		}
	default:
		return ErrUseLeaseInvalid
	}
	return nil
}

func cloneRecord(record Record) Record {
	copy := record
	copy.Value = append([]byte(nil), record.Value...)
	return copy
}
