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
