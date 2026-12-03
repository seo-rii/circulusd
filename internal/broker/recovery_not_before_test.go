package broker

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// A wait for a claimed attempt tells the caller when the attempt becomes
// closable, so it does not have to poll or know the start grace itself.
func TestRecoveryWaitForAClaimedStartCarriesItsNotBefore(t *testing.T) {
	t.Parallel()
	for index, status := range []LedgerStatus{LedgerAbsent, LedgerUnknown, LedgerInflight} {
		for _, abort := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/abort=%t", status, abort), func(t *testing.T) {
				base := time.Unix(1_900_500_000+int64(index)*1_000, 0).UTC()
				c := newClaimedStartCase(t, base, ReplayNever, status)
				if abort {
					c.abort()
				}
				closableAt := c.dispatch.Deadline.Add(DispatchStartGrace)
				// An in-progress ledger record of a turn nobody aborted waits for
				// that abort, not for a time, so its wait carries no NotBefore.
				unbounded := status == LedgerInflight && !abort
				wantNotBefore := closableAt
				if unbounded {
					wantNotBefore = time.Time{}
				}
				c.setStoreClock(base)
				waiting, err := c.coordinator.RecoverEffect(context.Background(), baseRecoveryRequest(base, "wait"))
				if err != nil || waiting.Action != RecoveryWaitExternal || !waiting.NotBefore.Equal(wantNotBefore) {
					t.Fatalf("RecoverEffect() = %#v, %v; want a wait with NotBefore %v", waiting, err, wantNotBefore)
				}
				// At the grace end a new operation decides, except for the
				// unbounded wait, which goes on.
				c.setStoreClock(closableAt)
				decided, err := c.coordinator.RecoverEffect(context.Background(), baseRecoveryRequest(closableAt, "decide"))
				want := RecoverySettleInterrupted
				if unbounded {
					want = RecoveryWaitExternal
				}
				if err != nil || decided.Action != want || !decided.NotBefore.IsZero() {
					t.Fatalf("RecoverEffect() at NotBefore = %#v, %v; want %s", decided, err, want)
				}
			})
		}
	}
}

// The operation that reserved a retry keeps replaying a wait once that retry
// is claimed, however much time passes. Its NotBefore names the instant from
// which a new operation closes the retry attempt.
func TestRecoveryReplayOfAClaimedRetryNamesWhenANewOperationCanCloseIt(t *testing.T) {
	t.Parallel()
	base := time.Unix(1_900_510_000, 0).UTC()
	c := newClaimedStartCase(t, base, ReplayIdempotencyKey, LedgerAbsent)
	recoveryNow := c.dispatch.Deadline.Add(DispatchStartGrace)
	c.setStoreClock(recoveryNow)
	request := baseRecoveryRequest(recoveryNow, "reserve-retry")
	reserved, err := c.coordinator.RecoverEffect(context.Background(), request)
	if err != nil || reserved.Action != RecoveryReplay || !reserved.NotBefore.IsZero() {
		t.Fatalf("RecoverEffect() = %#v, %v", reserved, err)
	}
	retry := *reserved.DispatchPermit
	if _, err := c.coordinator.ClaimDispatchStart(context.Background(), DispatchStartRequest{
		Authority: baseAuthority(recoveryNow), Now: recoveryNow, Dispatch: retry, CommandDigest: digest(161),
	}); err != nil {
		t.Fatalf("retry claim: %v", err)
	}
	closableAt := retry.Deadline.Add(DispatchStartGrace)
	late := closableAt.Add(30 * time.Minute)
	c.setStoreClock(late)
	same := request
	same.Now, same.Authority = late, baseAuthority(late)
	waiting, err := c.coordinator.RecoverEffect(context.Background(), same)
	if err != nil || waiting.Action != RecoveryWaitExternal || !waiting.NotBefore.Equal(closableAt) {
		t.Fatalf("replayed RecoverEffect() = %#v, %v; want a wait naming %v", waiting, err, closableAt)
	}
	closed, err := c.coordinator.RecoverEffect(context.Background(), baseRecoveryRequest(late, "close-retry"))
	if err != nil || closed.Action != RecoveryReplay || closed.DispatchPermit == nil || closed.DispatchPermit.DispatchAttempt != 3 {
		t.Fatalf("RecoverEffect() under a new key = %#v, %v; want attempt 3", closed, err)
	}
}

// A start claim that lands between recovery's read and its closing transition
// is reported by the store; that wait carries the same bound.
func TestRecoveryWaitForAConcurrentStartClaimCarriesItsNotBefore(t *testing.T) {
	t.Parallel()
	for index, policy := range []ReplayPolicy{ReplayIdempotencyKey, ReplayNever, ReplayConfirm} {
		t.Run(string(policy), func(t *testing.T) {
			now := time.Unix(1_900_520_000+int64(index), 0).UTC()
			snapshot := baseSnapshot(now)
			snapshot.ActiveEffect = baseEffect(EffectPrepared)
			snapshot.ActiveEffect.ReplayPolicy = policy
			snapshot.ActiveEffect.PreparationPermit.ReplayPolicy = policy
			store := newFakeStore(snapshot)
			var coordinator *Coordinator
			var dispatch DispatchPermit
			ledger := &fakeLedger{lookup: func(_ context.Context, _ LedgerLookup) (LedgerRecord, error) {
				claim, claimErr := coordinator.ClaimDispatchStart(context.Background(), DispatchStartRequest{
					Authority: baseAuthority(now), Now: now, Dispatch: dispatch, CommandDigest: digest(135),
				})
				if claimErr != nil || !claim.Fresh {
					return LedgerRecord{}, errors.New("concurrent start claim failed")
				}
				return routedRecord(LedgerUnknown), nil
			}}
			coordinator = mustCoordinator(t, store, ledger)
			dispatchRequest := baseDispatchRequest(now)
			dispatchRequest.PreparationPermit.ReplayPolicy = policy
			dispatch, err := coordinator.AdmitDispatch(context.Background(), dispatchRequest)
			if err != nil {
				t.Fatalf("AdmitDispatch() error = %v", err)
			}
			decision, err := coordinator.RecoverEffect(context.Background(), baseRecoveryRequest(now, "stale-read-start-race"))
			if err != nil || decision.Action != RecoveryWaitExternal || !decision.NotBefore.Equal(dispatch.Deadline.Add(DispatchStartGrace)) {
				t.Fatalf("RecoverEffect() = %#v, %v; want a wait until %v", decision, err, dispatch.Deadline.Add(DispatchStartGrace))
			}
		})
	}
}
