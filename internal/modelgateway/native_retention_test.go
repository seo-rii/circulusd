package modelgateway

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/celld"
	"github.com/hancomac/circulusd/internal/effectledger"
	"github.com/hancomac/circulusd/internal/identity"
)

type nativeModelClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *nativeModelClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *nativeModelClock) Advance(duration time.Duration) {
	clock.mu.Lock()
	clock.now = clock.now.Add(duration)
	clock.mu.Unlock()
}

// Fences outlive the latest pre-write grant (24h) plus the settled window.
const nativeModelRetentionHorizon = 26 * time.Hour

func newNativeModelRetentionFixture(t *testing.T) (*sessionQuotaFixture, *nativeModelClock) {
	t.Helper()
	f := newSessionQuotaFixture(t)
	clock := &nativeModelClock{now: time.Now()}
	f.factory.now = clock.Now
	return f, clock
}

// admitFresh provisions a grant for a new turn and invocation in the fixture
// Session and reserves its tokens.
func admitFresh(t *testing.T, f *sessionQuotaFixture, clock *nativeModelClock, seed byte, tokens uint64) (QuotaRequest, ValidatedAuthority, error) {
	t.Helper()
	scope := f.reference.scope
	scope.TurnID, scope.EffectID, scope.InvocationID = mustID(t, identity.Turn, seed), mustID(t, identity.Effect, seed), mustID(t, identity.Invocation, seed)
	grant := nativeModelGrant(t, f.reference, scope, "fixture-retention-"+scope.InvocationID.String())
	grant.ExpiresAtUnixNano = clock.Now().Add(time.Minute).UnixNano()
	if err := f.factory.ProvisionGrant(context.Background(), grant); err != nil {
		return QuotaRequest{}, scope, err
	}
	request := nativeModelQuotaRequest(f.reference, scope)
	request.ContextTokens, request.OutputTokens = tokens/2, tokens-tokens/2
	_, err := f.factory.Candidates().Quota.Admit(context.Background(), request)
	return request, scope, err
}

func (f *sessionQuotaFixture) nativeState(t *testing.T) *nativeModelState {
	t.Helper()
	f.source.mu.Lock()
	snapshot := f.source.objects[f.factory.objectID]
	f.source.mu.Unlock()
	state, err := f.factory.decodeState(snapshot.State)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestNativeModelSettledReservationsDoNotExhaustRecords(t *testing.T) {
	f, clock := newNativeModelRetentionFixture(t)
	for index := range 40 {
		request, scope, err := admitFresh(t, f, clock, byte(0x80+index), 20)
		if err != nil {
			t.Fatalf("admission %d after settled history: %v", index, err)
		}
		permit, found, err := f.factory.InspectReservation(context.Background(), request)
		if err != nil || !found {
			t.Fatalf("reservation %d: %v", index, err)
		}
		f.reference.scope, f.request, f.permit = scope, request, permit
		f.setReceipt(f.settlement(0, broker.RecoverySettlementFailed, effectledger.Terminal{}))
		if receipt, err := f.bridge.Reconcile(context.Background(), request, f.operation); err != nil || receipt.Disposition != QuotaDispositionRelease {
			t.Fatalf("release %d: %v", index, err)
		}
		clock.Advance(nativeModelRetentionHorizon)
	}
	state := f.nativeState(t)
	if records := len(state.Fences) + len(state.Grants) + len(state.Reservations) + len(state.Projections); records > 8 {
		t.Fatalf("settled admission records were retained: %d", records)
	}
}

func TestNativeModelConsumedReservationIsNotOutstanding(t *testing.T) {
	f, clock := newNativeModelRetentionFixture(t)
	terminal := f.commitResult(t, Usage{11, 17})
	f.setReceipt(f.settlement(1, "", terminal))
	if receipt, err := f.bridge.Reconcile(context.Background(), f.request, f.operation); err != nil || receipt.Disposition != QuotaDispositionConsume {
		t.Fatalf("consume: %v", err)
	}
	// The limit is 100 outstanding tokens; the consumed 28 no longer count.
	for index := range 6 {
		_, _, err := admitFresh(t, f, clock, byte(0x80+index), 20)
		if index < 5 && err != nil {
			t.Fatalf("admission %d with consumed history: %v", index, err)
		}
		if index == 5 && !errors.Is(err, ErrQuotaExceeded) {
			t.Fatalf("outstanding reservations overspent: %v", err)
		}
	}
}

func TestNativeModelHeldReservationKeepsAuthorityAndCapacity(t *testing.T) {
	f, clock := newNativeModelRetentionFixture(t)
	clock.Advance(nativeModelRetentionHorizon + 2*time.Hour)
	if _, found, err := f.factory.InspectReservation(context.Background(), f.request); err != nil || !found {
		t.Fatalf("held reservation was pruned: %v", err)
	}
	state := f.nativeState(t)
	if len(state.Grants) != 1 || len(state.Fences) != 1 || len(state.Reservations) != 1 {
		t.Fatal("held reservation lost its grant or fence")
	}
	// 28 tokens remain outstanding: three 24-token admissions fit, a fourth does not.
	for index := range 4 {
		_, _, err := admitFresh(t, f, clock, byte(0x80+index), 24)
		if (index < 3) != (err == nil) {
			t.Fatalf("admission %d next to a held reservation: %v", index, err)
		}
	}
}

func TestNativeModelFenceRetentionStillRejectsStaleProvisioning(t *testing.T) {
	f, clock := newNativeModelRetentionFixture(t)
	request, scope, err := admitFresh(t, f, clock, 0x90, 20)
	if err != nil {
		t.Fatal(err)
	}
	permit, _, err := f.factory.InspectReservation(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	f.reference.scope, f.request, f.permit = scope, request, permit
	f.setReceipt(f.settlement(0, broker.RecoverySettlementFailed, effectledger.Terminal{}))
	if _, err := f.bridge.Reconcile(context.Background(), request, f.operation); err != nil {
		t.Fatal(err)
	}
	rotated := scope
	rotated.Generations.Placement++
	if err := f.factory.SetCurrentAuthority(context.Background(), rotated); err != nil {
		t.Fatal(err)
	}
	rotatedAt := clock.Now()
	stale := scope
	stale.EffectID, stale.InvocationID = mustID(t, identity.Effect, 0xa0), mustID(t, identity.Invocation, 0xa0)
	provisionStale := func() error {
		grant := nativeModelGrant(t, f.reference, stale, "fixture-stale-pre-rotation")
		grant.ExpiresAtUnixNano = clock.Now().Add(time.Minute).UnixNano()
		return f.factory.ProvisionGrant(context.Background(), grant)
	}
	clock.Advance(time.Minute + defaultNativeSettledRetention + time.Second)
	if err := provisionStale(); !errors.Is(err, ErrStaleAuthority) {
		t.Fatalf("pruning the settled reservation re-admitted a stale fence: %v", err)
	}
	if _, found, err := f.factory.InspectReservation(context.Background(), request); err != nil || found {
		t.Fatalf("settled reservation outlived its retention: %v", err)
	}
	if state := f.nativeState(t); state.Fences[nativeFenceKey(scope)] != rotated {
		t.Fatal("rotated fence was pruned while a pre-rotation grant could still be valid")
	}
	clock.Advance(rotatedAt.Add(nativeMaximumGrantLifetime+defaultNativeSettledRetention).Sub(clock.Now()) - time.Second)
	if err := provisionStale(); !errors.Is(err, ErrStaleAuthority) {
		t.Fatalf("fence was pruned before every pre-rotation grant expired: %v", err)
	}
	clock.Advance(2 * time.Second)
	if _, _, err := f.factory.InspectReservation(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if state := f.nativeState(t); len(state.FenceWrittenAt) != len(state.Fences) {
		t.Fatal("fence write times diverged from fences")
	} else if _, found := state.Fences[nativeFenceKey(scope)]; found {
		t.Fatal("an unreferenced fence outlived its retention")
	}
}

func TestNativeModelReadsExactV2State(t *testing.T) {
	f, _ := newNativeModelRetentionFixture(t)
	state := f.nativeState(t)
	legacy := nativeModelStateV2{"circulus.native-model-admission.v2", state.ObjectID, state.PolicyDigest, state.Fences, state.Grants, state.Reservations, state.Projections}
	value, err := nativeEncodeValue(reflect.ValueOf(legacy))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := canonical.Encode(value, f.factory.stateOptions())
	if err != nil {
		t.Fatal(err)
	}
	converted, err := f.factory.decodeState(encoded)
	if err != nil || converted.Protocol != nativeModelProtocol || !reflect.DeepEqual(converted.Reservations, state.Reservations) || len(converted.FenceWrittenAt) != 0 {
		t.Fatalf("exact v2 state could not reopen: %v", err)
	}
	members := value.(canonical.Map)
	members["FenceWrittenAt"] = canonical.Array{}
	aliased, _ := canonical.Encode(members, f.factory.stateOptions())
	if _, err := f.factory.decodeState(aliased); err == nil {
		t.Fatal("v2 silently accepted v3 fence fields")
	}
	f.source.mu.Lock()
	snapshot := f.source.objects[f.factory.objectID]
	snapshot.State = encoded
	snapshot.StateDigest = celld.Digest(sha256.Sum256(encoded))
	f.source.objects[f.factory.objectID] = snapshot
	f.source.mu.Unlock()
	if _, found, err := f.factory.InspectReservation(context.Background(), f.request); err != nil || !found {
		t.Fatalf("v2 reservation lost: %v", err)
	}
	if upgraded := f.nativeState(t); upgraded.Protocol != nativeModelProtocol || len(upgraded.FenceWrittenAt) != len(upgraded.Fences) {
		t.Fatal("v2 fences did not receive conservative write times")
	}
}
