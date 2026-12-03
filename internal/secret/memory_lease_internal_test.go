package secret

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type leaseTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *leaseTestClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *leaseTestClock) Advance(duration time.Duration) {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	clock.now = clock.now.Add(duration)
}

func gatewayLeaseRecovery(record Record, recoveryID string) UseRecoveryBinding {
	return withTestAuthority(UseRecoveryBinding{
		TenantID: record.TenantID, SubjectID: "subject_AAAAAAAAAAAAAAAAAAAAAAAAAA",
		SessionID: "sess_AAAAAAAAAAAAAAAAAAAAAAAAAA", WorkspaceID: "ws_AAAAAAAAAAAAAAAAAAAAAAAAAA",
		SecretID: record.SecretID, SecretVersion: record.Version, Exposure: record.Exposure,
		RecoveryID: recoveryID, Endpoint: record.Endpoint, Audience: record.Audience,
	})
}

func TestMemoryStoreAllowsConcurrentUsesAndHoldsOnlyUncertainOnes(t *testing.T) {
	ctx := context.Background()
	// testUseAdmission issues permits at wall-clock time; the store clock sits
	// just after that so admissions are already valid when BeginUse runs.
	clock := &leaseTestClock{now: time.Now().Round(0).UTC().Add(time.Second)}
	store := NewMemoryStoreWithClock(clock.Now)
	record := Record{
		SecretID: "secret_reader_writer", TenantID: "tenant_AAAAAAAAAAAAAAAAAAAAAAAAAA", Version: 1,
		Exposure: ExposureGatewayHeader, Value: []byte("shared-value"), InjectionName: "Authorization",
		Endpoint: "https://gateway.internal", Audience: "gateway.internal", Active: true,
	}
	if err := store.CompareAndSwap(ctx, 0, record); err != nil {
		t.Fatalf("CompareAndSwap(create) error = %v", err)
	}
	next := record
	next.Version = 2
	next.Value = []byte("rotated-value")

	uncertain := gatewayLeaseRecovery(record, "op_AAAAAAAAAAAAAAAAAAAAAAAAAA")
	inFlight := gatewayLeaseRecovery(record, "op_BBBBBBBBBBBBBBBBBBBBBBBBBA")
	_, uncertainLease, err := store.BeginUse(ctx, BeginUseRequest{
		TenantID: record.TenantID, SecretID: record.SecretID, ExpectedVersion: 1,
		Recovery: uncertain, Admission: testUseAdmission(record, uncertain),
	})
	if err != nil {
		t.Fatalf("BeginUse(first) error = %v", err)
	}
	_, inFlightLease, err := store.BeginUse(ctx, BeginUseRequest{
		TenantID: record.TenantID, SecretID: record.SecretID, ExpectedVersion: 1,
		Recovery: inFlight, Admission: testUseAdmission(record, inFlight),
	})
	if err != nil {
		t.Fatalf("BeginUse(concurrent) error = %v", err)
	}
	if err := store.CompareAndSwap(ctx, 1, next); !errors.Is(err, ErrStoreInUse) {
		t.Fatalf("CompareAndSwap(two active uses) error = %v, want ErrStoreInUse", err)
	}

	holdUntil := clock.Now().Add(time.Minute)
	for name, hold := range map[string]UseRecoveryHold{
		"after authority deadline": {
			Lease: uncertainLease, Recovery: uncertain, HoldUntil: uncertain.AuthorityExpiresAt.Add(time.Second),
		},
		"other lease's recovery": {Lease: uncertainLease, Recovery: inFlight, HoldUntil: holdUntil},
		"non-canonical deadline": {
			Lease: uncertainLease, Recovery: uncertain, HoldUntil: holdUntil.In(time.FixedZone("UTC+9", 9*60*60)),
		},
		"zero deadline": {Lease: uncertainLease, Recovery: uncertain},
	} {
		if err := store.HoldUseForRecovery(ctx, hold); !errors.Is(err, ErrUseLeaseInvalid) {
			t.Fatalf("HoldUseForRecovery(%s) error = %v, want ErrUseLeaseInvalid", name, err)
		}
	}
	hold := UseRecoveryHold{Lease: uncertainLease, Recovery: uncertain, HoldUntil: holdUntil}
	if err := store.HoldUseForRecovery(ctx, hold); err != nil {
		t.Fatalf("HoldUseForRecovery() error = %v", err)
	}
	if err := store.HoldUseForRecovery(ctx, hold); err != nil {
		t.Fatalf("HoldUseForRecovery(repeat) error = %v", err)
	}
	extended := hold
	extended.HoldUntil = holdUntil.Add(time.Minute)
	if err := store.HoldUseForRecovery(ctx, extended); !errors.Is(err, ErrUseLeaseInvalid) {
		t.Fatalf("HoldUseForRecovery(extend) error = %v, want ErrUseLeaseInvalid", err)
	}

	if err := store.EndUse(ctx, inFlightLease); err != nil {
		t.Fatalf("EndUse(in-flight) error = %v", err)
	}
	if err := store.CompareAndSwap(ctx, 1, next); !errors.Is(err, ErrStoreInUse) {
		t.Fatalf("CompareAndSwap(unexpired hold) error = %v, want ErrStoreInUse", err)
	}
	clock.Advance(time.Minute)
	if err := store.ValidateUseRecovery(ctx, uncertain); err != nil {
		t.Fatalf("ValidateUseRecovery(expired hold) error = %v", err)
	}
	page, err := store.ListPendingUseRecoveries(ctx, PendingUseRecoveryQuery{TenantID: record.TenantID, Limit: 10})
	if err != nil || len(page.Recoveries) != 1 || page.Recoveries[0] != uncertain {
		t.Fatalf("ListPendingUseRecoveries(expired hold) = %#v, %v", page, err)
	}
	if err := store.CompareAndSwap(ctx, 1, next); err != nil {
		t.Fatalf("CompareAndSwap(expired hold) error = %v", err)
	}
	if err := store.CompleteUseRecovery(ctx, uncertain); err != nil {
		t.Fatalf("CompleteUseRecovery(after rotation) error = %v", err)
	}
	if len(store.leasesByKey) != 0 || len(store.heldUntilByLease) != 0 || len(store.leases) != 0 {
		t.Fatalf("completed leases left state: byKey=%d held=%d leases=%d",
			len(store.leasesByKey), len(store.heldUntilByLease), len(store.leases))
	}
}

func TestMemoryStoreKeepsSandboxReservationsExclusivePerInvocation(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	record := Record{
		SecretID: "secret_invocation_exclusive", TenantID: "tenant_AAAAAAAAAAAAAAAAAAAAAAAAAA", Version: 1,
		Exposure: ExposureSandboxEnv, Value: []byte("sandbox-value"), InjectionName: "SERVICE_TOKEN", Active: true,
	}
	if err := store.CompareAndSwap(ctx, 0, record); err != nil {
		t.Fatalf("CompareAndSwap() error = %v", err)
	}
	reserve := func(invocationID string, recoveryID string) error {
		recovery := withTestAuthority(UseRecoveryBinding{
			TenantID: record.TenantID, SubjectID: "subject_AAAAAAAAAAAAAAAAAAAAAAAAAA",
			SessionID: "sess_AAAAAAAAAAAAAAAAAAAAAAAAAA", WorkspaceID: "ws_AAAAAAAAAAAAAAAAAAAAAAAAAA",
			SecretID: record.SecretID, SecretVersion: 1, Exposure: record.Exposure,
			InvocationID: invocationID, RecoveryID: recoveryID,
			ResolvedCacheKey: "sha256:" + strings.Repeat("a", 64),
		})
		_, err := store.ReserveUse(ctx, ReserveUseRequest{
			TenantID: record.TenantID, SecretID: record.SecretID, ExpectedVersion: 1,
			Recovery: recovery, Admission: testUseAdmission(record, recovery),
		})
		return err
	}
	if err := reserve("inv_AAAAAAAAAAAAAAAAAAAAAAAAAA", "op_AAAAAAAAAAAAAAAAAAAAAAAAAA"); err != nil {
		t.Fatalf("ReserveUse(first invocation) error = %v", err)
	}
	if err := reserve("inv_AAAAAAAAAAAAAAAAAAAAAAAAAA", "op_BBBBBBBBBBBBBBBBBBBBBBBBBA"); !errors.Is(err, ErrStoreInUse) {
		t.Fatalf("ReserveUse(same invocation) error = %v, want ErrStoreInUse", err)
	}
	if err := reserve("inv_BBBBBBBBBBBBBBBBBBBBBBBBBA", "op_CCCCCCCCCCCCCCCCCCCCCCCCCA"); err != nil {
		t.Fatalf("ReserveUse(other invocation) error = %v", err)
	}
}

// A provider key in steady use always has some lease, so a revocation that
// only succeeds with none would never run. Once it has been asked for, new
// uses are refused and it completes when the existing ones end.
func TestMemoryStoreRevocationIsNotStarvedByOverlappingUses(t *testing.T) {
	ctx := context.Background()
	clock := &leaseTestClock{now: time.Now().Round(0).UTC().Add(time.Second)}
	store := NewMemoryStoreWithClock(clock.Now)
	record := Record{
		SecretID: "secret_revocation", TenantID: "tenant_AAAAAAAAAAAAAAAAAAAAAAAAAA", Version: 1,
		Exposure: ExposureGatewayHeader, Value: []byte("leaked-value"), InjectionName: "Authorization",
		Endpoint: "https://gateway.internal", Audience: "gateway.internal", Active: true,
	}
	if err := store.CompareAndSwap(ctx, 0, record); err != nil {
		t.Fatalf("CompareAndSwap(create) error = %v", err)
	}
	revoked := record
	revoked.Version = 2
	revoked.Active = false
	revoked.Value = nil
	begin := func(recoveryID string) (UseLease, error) {
		recovery := gatewayLeaseRecovery(record, recoveryID)
		_, lease, err := store.BeginUse(ctx, BeginUseRequest{
			TenantID: record.TenantID, SecretID: record.SecretID, ExpectedVersion: 1,
			Recovery: recovery, Admission: testUseAdmission(record, recovery),
		})
		return lease, err
	}

	first, err := begin("op_AAAAAAAAAAAAAAAAAAAAAAAAAA")
	if err != nil {
		t.Fatalf("BeginUse(first) error = %v", err)
	}
	// A rotation that keeps the secret active does not stop new uses.
	rotated := record
	rotated.Version = 2
	rotated.Value = []byte("rotated-value")
	if err := store.CompareAndSwap(ctx, 1, rotated); !errors.Is(err, ErrStoreInUse) {
		t.Fatalf("CompareAndSwap(rotate during use) error = %v, want ErrStoreInUse", err)
	}
	second, err := begin("op_BBBBBBBBBBBBBBBBBBBBBBBBBA")
	if err != nil {
		t.Fatalf("BeginUse(after a refused rotation) error = %v", err)
	}

	if err := store.CompareAndSwap(ctx, 1, revoked); !errors.Is(err, ErrStoreInUse) {
		t.Fatalf("CompareAndSwap(revoke during use) error = %v, want ErrStoreInUse", err)
	}
	// The overlapping request that used to keep the fence up is refused.
	if _, err := begin("op_CCCCCCCCCCCCCCCCCCCCCCCCCA"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("BeginUse(after a refused revocation) error = %v, want ErrSecretNotFound", err)
	}
	if err := store.EndUse(ctx, first); err != nil {
		t.Fatalf("EndUse(first) error = %v", err)
	}
	if err := store.CompareAndSwap(ctx, 1, revoked); !errors.Is(err, ErrStoreInUse) {
		t.Fatalf("CompareAndSwap(revoke with one use left) error = %v, want ErrStoreInUse", err)
	}
	if err := store.EndUse(ctx, second); err != nil {
		t.Fatalf("EndUse(second) error = %v", err)
	}
	if err := store.CompareAndSwap(ctx, 1, revoked); err != nil {
		t.Fatalf("CompareAndSwap(revoke after the existing uses ended) error = %v", err)
	}
	if len(store.revoking) != 0 {
		t.Fatalf("completed revocation left %d pending marker(s)", len(store.revoking))
	}

	// Reactivating the secret makes it usable again.
	reactivated := record
	reactivated.Version = 3
	reactivated.Value = []byte("replacement-value")
	if err := store.CompareAndSwap(ctx, 2, reactivated); err != nil {
		t.Fatalf("CompareAndSwap(reactivate) error = %v", err)
	}
	recovery := gatewayLeaseRecovery(reactivated, "op_DDDDDDDDDDDDDDDDDDDDDDDDDA")
	if _, _, err := store.BeginUse(ctx, BeginUseRequest{
		TenantID: record.TenantID, SecretID: record.SecretID, ExpectedVersion: 3,
		Recovery: recovery, Admission: testUseAdmission(reactivated, recovery),
	}); err != nil {
		t.Fatalf("BeginUse(reactivated) error = %v", err)
	}
}

// A sandbox use that reserved before the revocation was asked for must not
// receive the credential afterwards.
func TestMemoryStoreRevocationRefusesReservedAcquisition(t *testing.T) {
	ctx := context.Background()
	clock := &leaseTestClock{now: time.Now().Round(0).UTC().Add(time.Second)}
	store := NewMemoryStoreWithClock(clock.Now)
	record := Record{
		SecretID: "secret_sandbox_revocation", TenantID: "tenant_AAAAAAAAAAAAAAAAAAAAAAAAAA", Version: 1,
		Exposure: ExposureSandboxEnv, Value: []byte("leaked-value"), InjectionName: "API_TOKEN", Active: true,
	}
	if err := store.CompareAndSwap(ctx, 0, record); err != nil {
		t.Fatalf("CompareAndSwap(create) error = %v", err)
	}
	recovery := withTestAuthority(UseRecoveryBinding{
		TenantID: record.TenantID, SubjectID: "subject_AAAAAAAAAAAAAAAAAAAAAAAAAA",
		SessionID: "sess_AAAAAAAAAAAAAAAAAAAAAAAAAA", WorkspaceID: "ws_AAAAAAAAAAAAAAAAAAAAAAAAAA",
		SecretID: record.SecretID, SecretVersion: 1, Exposure: record.Exposure,
		InvocationID: "inv_AAAAAAAAAAAAAAAAAAAAAAAAAA", RecoveryID: "op_AAAAAAAAAAAAAAAAAAAAAAAAAA",
		ResolvedCacheKey: "sha256:" + strings.Repeat("a", 64),
	})
	lease, err := store.ReserveUse(ctx, ReserveUseRequest{
		TenantID: record.TenantID, SecretID: record.SecretID, ExpectedVersion: 1,
		Recovery: recovery, Admission: testUseAdmission(record, recovery),
	})
	if err != nil {
		t.Fatalf("ReserveUse() error = %v", err)
	}
	revoked := record
	revoked.Version = 2
	revoked.Active = false
	revoked.Value = nil
	if err := store.CompareAndSwap(ctx, 1, revoked); !errors.Is(err, ErrStoreInUse) {
		t.Fatalf("CompareAndSwap(revoke during reservation) error = %v, want ErrStoreInUse", err)
	}
	acquired, err := store.AcquireReservedUse(ctx, AcquireReservedUseRequest{
		TenantID: record.TenantID, SecretID: record.SecretID, ExpectedVersion: 1,
		Recovery: recovery, Lease: lease, Admission: testUseAdmission(record, recovery),
	})
	if !errors.Is(err, ErrSecretNotFound) || len(acquired.Value) != 0 {
		t.Fatalf("AcquireReservedUse(after a refused revocation) = %d value bytes, %v; want none and ErrSecretNotFound", len(acquired.Value), err)
	}
	if err := store.EndUse(ctx, lease); err != nil {
		t.Fatalf("EndUse() error = %v", err)
	}
	if err := store.CompareAndSwap(ctx, 1, revoked); err != nil {
		t.Fatalf("CompareAndSwap(revoke after release) error = %v", err)
	}
}

// A running use has a lease and a recovery binding like an uncertain one. Only
// uses that were held or marked, or whose authority has ended, may be handed
// to a reconciler.
func TestMemoryStoreEnumeratesOnlyUsesThatNeedRecovery(t *testing.T) {
	ctx := context.Background()
	clock := &leaseTestClock{now: time.Now().Round(0).UTC().Add(time.Second)}
	store := NewMemoryStoreWithClock(clock.Now)
	record := Record{
		SecretID: "secret_pending_scope", TenantID: "tenant_AAAAAAAAAAAAAAAAAAAAAAAAAA", Version: 1,
		Exposure: ExposureGatewayHeader, Value: []byte("shared-value"), InjectionName: "Authorization",
		Endpoint: "https://gateway.internal", Audience: "gateway.internal", Active: true,
	}
	if err := store.CompareAndSwap(ctx, 0, record); err != nil {
		t.Fatalf("CompareAndSwap(create) error = %v", err)
	}
	begin := func(recoveryID string, authorityExpiresAt time.Time) (UseLease, UseRecoveryBinding) {
		t.Helper()
		recovery := gatewayLeaseRecovery(record, recoveryID)
		if !authorityExpiresAt.IsZero() {
			recovery.AuthorityExpiresAt = authorityExpiresAt
		}
		admission := testUseAdmission(record, recovery)
		if !authorityExpiresAt.IsZero() {
			admission.HandleExpiresAt = authorityExpiresAt
			admission.ExpiresAt = authorityExpiresAt
		}
		_, lease, err := store.BeginUse(ctx, BeginUseRequest{
			TenantID: record.TenantID, SecretID: record.SecretID, ExpectedVersion: 1,
			Recovery: recovery, Admission: admission,
		})
		if err != nil {
			t.Fatalf("BeginUse(%s) error = %v", recoveryID, err)
		}
		return lease, recovery
	}
	pending := func() []string {
		t.Helper()
		page, err := store.ListPendingUseRecoveries(ctx, PendingUseRecoveryQuery{TenantID: record.TenantID, Limit: 10})
		if err != nil {
			t.Fatalf("ListPendingUseRecoveries() error = %v", err)
		}
		ids := make([]string, 0, len(page.Recoveries))
		for _, recovery := range page.Recoveries {
			ids = append(ids, recovery.RecoveryID)
		}
		return ids
	}

	runningLease, running := begin("op_AAAAAAAAAAAAAAAAAAAAAAAAAA", time.Time{})
	heldLease, held := begin("op_BBBBBBBBBBBBBBBBBBBBBBBBBA", time.Time{})
	markedLease, marked := begin("op_CCCCCCCCCCCCCCCCCCCCCCCCCA", time.Time{})
	_, expiring := begin("op_DDDDDDDDDDDDDDDDDDDDDDDDDA", clock.Now().Add(30*time.Second))
	if ids := pending(); len(ids) != 0 {
		t.Fatalf("pending recoveries with four running uses = %v, want none", ids)
	}

	if err := store.HoldUseForRecovery(ctx, UseRecoveryHold{
		Lease: heldLease, Recovery: held, HoldUntil: clock.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("HoldUseForRecovery() error = %v", err)
	}
	if err := store.MarkUseForRecovery(ctx, markedLease, running); !errors.Is(err, ErrUseLeaseInvalid) {
		t.Fatalf("MarkUseForRecovery(another lease's binding) error = %v, want ErrUseLeaseInvalid", err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := store.MarkUseForRecovery(ctx, markedLease, marked); err != nil {
			t.Fatalf("MarkUseForRecovery(attempt %d) error = %v", attempt, err)
		}
	}
	if ids := pending(); len(ids) != 2 || ids[0] != held.RecoveryID || ids[1] != marked.RecoveryID {
		t.Fatalf("pending recoveries = %v, want the held and the marked use", ids)
	}

	// A use that is still unfinished after its authority ended is abandoned,
	// whatever happened to the process that started it.
	clock.Advance(30 * time.Second)
	if ids := pending(); len(ids) != 3 || ids[2] != expiring.RecoveryID {
		t.Fatalf("pending recoveries after one authority deadline = %v, want the expired use as well", ids)
	}

	// A mark does not shorten the fence the way an expired hold does.
	clock.Advance(time.Minute)
	if err := store.EndUse(ctx, runningLease); err != nil {
		t.Fatalf("EndUse(running) error = %v", err)
	}
	if err := store.CompleteUseRecovery(ctx, expiring); err != nil {
		t.Fatalf("CompleteUseRecovery(expired authority) error = %v", err)
	}
	next := record
	next.Version = 2
	next.Value = []byte("rotated-value")
	if err := store.CompareAndSwap(ctx, 1, next); !errors.Is(err, ErrStoreInUse) {
		t.Fatalf("CompareAndSwap(marked use outstanding) error = %v, want ErrStoreInUse", err)
	}
	if err := store.CompleteUseRecovery(ctx, marked); err != nil {
		t.Fatalf("CompleteUseRecovery(marked) error = %v", err)
	}
	if err := store.CompareAndSwap(ctx, 1, next); err != nil {
		t.Fatalf("CompareAndSwap(only an expired hold left) error = %v", err)
	}
	if len(store.markedByLease) != 0 {
		t.Fatalf("completed recovery left %d mark(s)", len(store.markedByLease))
	}
}
