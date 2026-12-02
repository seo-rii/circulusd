package broker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/identity"
)

type claimedStartCase struct {
	store       *fakeStore
	coordinator *Coordinator
	ledger      *fakeLedger
	dispatch    DispatchPermit
}

// newClaimedStartCase admits and durably claims attempt 1 at base. Its
// ledger answers every lookup with status for the attempt being asked about.
func newClaimedStartCase(t *testing.T, base time.Time, policy ReplayPolicy, status LedgerStatus) claimedStartCase {
	t.Helper()
	snapshot := baseSnapshot(base)
	snapshot.ActiveEffect = baseEffect(EffectPrepared)
	snapshot.ActiveEffect.ReplayPolicy = policy
	snapshot.ActiveEffect.PreparationPermit.ReplayPolicy = policy
	store := newFakeStore(snapshot)
	ledger := &fakeLedger{lookup: func(_ context.Context, query LedgerLookup) (LedgerRecord, error) {
		record := routedRecord(status)
		record.DispatchAttempt = query.DispatchAttempt
		return record, nil
	}}
	coordinator := mustCoordinator(t, store, ledger)
	request := baseDispatchRequest(base)
	request.PreparationPermit.ReplayPolicy = policy
	dispatch, err := coordinator.AdmitDispatch(context.Background(), request)
	if err != nil {
		t.Fatalf("AdmitDispatch() error = %v", err)
	}
	claim, err := coordinator.ClaimDispatchStart(context.Background(), DispatchStartRequest{
		Authority: baseAuthority(base), Now: base, Dispatch: dispatch, CommandDigest: digest(160),
	})
	if err != nil || !claim.Fresh {
		t.Fatalf("ClaimDispatchStart() = %#v, %v", claim, err)
	}
	return claimedStartCase{store: store, coordinator: coordinator, ledger: ledger, dispatch: dispatch}
}

func (c claimedStartCase) transitions() (preparations, dispatches, settlements, blocks int) {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	return c.store.prepareRetryTransitions, c.store.markDispatchTransitions, c.store.recoverySettlementTransitions, c.store.blockTransitions
}

func (c claimedStartCase) effect() EffectSnapshot {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	effect := *c.store.snapshot.ActiveEffect
	return effect
}

func (c claimedStartCase) abort() {
	c.store.mu.Lock()
	c.store.snapshot.AbortRequested = true
	c.store.mu.Unlock()
}

func (c claimedStartCase) setStoreClock(now time.Time) {
	c.store.mu.Lock()
	c.store.trustedNow = now
	c.store.mu.Unlock()
}

// The full recovery table for an attempt whose start claim committed but whose
// terminal fact never arrived: before its start grace every combination waits,
// and after it the attempt is closed as unknown by replay policy, never by
// restarting the same attempt.
func TestClaimedDispatchStartRecoveryMatrix(t *testing.T) {
	t.Parallel()
	policies := []ReplayPolicy{ReplaySafe, ReplayIdempotencyKey, ReplayNever, ReplayConfirm}
	statuses := []LedgerStatus{LedgerAbsent, LedgerUnknown, LedgerInflight}
	index := 0
	for _, status := range statuses {
		for _, policy := range policies {
			for _, abort := range []bool{false, true} {
				for _, elapsed := range []bool{false, true} {
					index++
					base := time.Unix(1_900_010_000+int64(index)*1_000, 0).UTC()
					name := fmt.Sprintf("%s/%s/abort=%t/grace_elapsed=%t", status, policy, abort, elapsed)
					want := RecoveryWaitExternal
					if elapsed && (status != LedgerInflight || abort) {
						switch {
						case policy == ReplayConfirm:
							want = RecoveryNeedsConfirmation
						case policy == ReplayNever || abort:
							want = RecoverySettleInterrupted
						default:
							want = RecoveryReplay
						}
					}
					t.Run(name, func(t *testing.T) {
						t.Parallel()
						c := newClaimedStartCase(t, base, policy, status)
						if abort {
							c.abort()
						}
						closeAt := c.dispatch.Deadline.Add(DispatchStartGrace)
						recoveryNow := closeAt.Add(-time.Millisecond)
						if elapsed {
							recoveryNow = closeAt
						}
						c.setStoreClock(recoveryNow)
						decision, err := c.coordinator.RecoverEffect(context.Background(), baseRecoveryRequest(recoveryNow, "claimed-start-matrix"))
						if err != nil || decision.Action != want {
							t.Fatalf("RecoverEffect() = %#v, %v; want %s", decision, err, want)
						}
						preparations, dispatches, settlements, blocks := c.transitions()
						effect := c.effect()
						switch want {
						case RecoveryWaitExternal:
							if preparations != 0 || dispatches != 1 || settlements != 0 || blocks != 0 || effect.State != EffectDispatched ||
								effect.DispatchAttempt != 1 || effect.LastDispatch.Start == nil {
								t.Fatalf("waiting recovery mutated state: %d/%d/%d/%d %+v", preparations, dispatches, settlements, blocks, effect)
							}
						case RecoverySettleInterrupted:
							if settlements != 1 || preparations != 0 || dispatches != 1 || effect.State != EffectSettled ||
								decision.SettlementReceipt == nil || decision.SettlementReceipt.RecoveryKind != RecoverySettlementInterrupted ||
								decision.SettlementReceipt.DispatchAttempt != 1 {
								t.Fatalf("interrupted recovery = %#v, transitions %d/%d/%d", decision, preparations, dispatches, settlements)
							}
						case RecoveryNeedsConfirmation:
							if blocks != 1 || preparations != 0 || dispatches != 1 || effect.State != EffectBlocked ||
								decision.BlockReceipt == nil || decision.BlockReceipt.DispatchAttempt != 1 {
								t.Fatalf("blocking recovery = %#v, transitions %d/%d/%d", decision, preparations, dispatches, blocks)
							}
						case RecoveryReplay:
							if preparations != 1 || dispatches != 2 || settlements != 0 || blocks != 0 ||
								decision.PreparationPermit == nil || decision.PreparationPermit.DispatchAttempt != 2 ||
								decision.DispatchPermit == nil || decision.DispatchPermit.DispatchAttempt != 2 ||
								effect.DispatchAttempt != 2 || effect.LastDispatch.Start != nil {
								t.Fatalf("retry recovery = %#v, transitions %d/%d, effect %+v", decision, preparations, dispatches, effect)
							}
						}
					})
				}
			}
		}
	}
}

// The Session store is the final authority on the start grace. When its own
// clock has not reached deadline+grace it refuses every closing transition
// and the coordinator keeps waiting instead of failing the recovery.
func TestClaimedDispatchStartStoreClockOverridesCoordinatorTime(t *testing.T) {
	t.Parallel()
	for index, policy := range []ReplayPolicy{ReplaySafe, ReplayNever, ReplayConfirm} {
		for _, abort := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/abort=%t", policy, abort), func(t *testing.T) {
				t.Parallel()
				base := time.Unix(1_900_100_000+int64(index)*1_000+map[bool]int64{false: 0, true: 500}[abort], 0).UTC()
				c := newClaimedStartCase(t, base, policy, LedgerUnknown)
				if abort {
					c.abort()
				}
				closeAt := c.dispatch.Deadline.Add(DispatchStartGrace)
				c.setStoreClock(closeAt.Add(-time.Second))
				decision, err := c.coordinator.RecoverEffect(context.Background(), baseRecoveryRequest(closeAt.Add(time.Minute), "store-clock"))
				if err != nil || decision.Action != RecoveryWaitExternal {
					t.Fatalf("RecoverEffect() = %#v, %v; want wait", decision, err)
				}
				preparations, dispatches, settlements, blocks := c.transitions()
				if preparations != 0 || dispatches != 1 || settlements != 0 || blocks != 0 {
					t.Fatalf("transitions = %d/%d/%d/%d", preparations, dispatches, settlements, blocks)
				}
			})
		}
	}
}

// A safe retry after the grace reserves exactly attempt 2. The claimed attempt
// stays consumed, a lost recovery response replays the same attempt-2 permit,
// and once attempt 2 is claimed recovery waits on it again.
func TestClaimedDispatchStartRetryNeverRestartsTheClaimedAttempt(t *testing.T) {
	t.Parallel()
	base := time.Unix(1_900_200_000, 0).UTC()
	c := newClaimedStartCase(t, base, ReplayIdempotencyKey, LedgerAbsent)
	recoveryNow := c.dispatch.Deadline.Add(DispatchStartGrace)
	c.setStoreClock(recoveryNow)
	request := baseRecoveryRequest(recoveryNow, "claimed-start-retry")
	first, err := c.coordinator.RecoverEffect(context.Background(), request)
	if err != nil || first.Action != RecoveryReplay || first.DispatchPermit == nil || first.DispatchPermit.DispatchAttempt != 2 {
		t.Fatalf("RecoverEffect() = %#v, %v", first, err)
	}
	if _, err := c.coordinator.ClaimDispatchStart(context.Background(), DispatchStartRequest{
		Authority: baseAuthority(base), Now: base, Dispatch: c.dispatch, CommandDigest: digest(160),
	}); !errors.Is(err, ErrFenceMismatch) {
		t.Fatalf("claim of the closed attempt error = %v, want fence mismatch", err)
	}
	replayed, err := c.coordinator.RecoverEffect(context.Background(), request)
	if err != nil || replayed.Action != RecoveryReplay || replayed.DispatchPermit == nil || !sameDispatchPermit(*replayed.DispatchPermit, *first.DispatchPermit) {
		t.Fatalf("replayed RecoverEffect() = %#v, %v", replayed, err)
	}
	claim, err := c.coordinator.ClaimDispatchStart(context.Background(), DispatchStartRequest{
		Authority: baseAuthority(recoveryNow), Now: recoveryNow, Dispatch: *first.DispatchPermit, CommandDigest: digest(161),
	})
	if err != nil || !claim.Fresh || claim.Permit.Dispatch.DispatchAttempt != 2 {
		t.Fatalf("attempt-2 claim = %#v, %v", claim, err)
	}
	again, err := c.coordinator.ClaimDispatchStart(context.Background(), DispatchStartRequest{
		Authority: baseAuthority(recoveryNow), Now: recoveryNow, Dispatch: *first.DispatchPermit, CommandDigest: digest(161),
	})
	if err != nil || again.Fresh {
		t.Fatalf("repeated attempt-2 claim = %#v, %v; want non-fresh replay", again, err)
	}
	for _, recovery := range []RecoveryRequest{request, baseRecoveryRequest(recoveryNow.Add(time.Second), "claimed-start-retry-2")} {
		decision, err := c.coordinator.RecoverEffect(context.Background(), recovery)
		if err != nil || decision.Action != RecoveryWaitExternal || decision.DispatchPermit != nil {
			t.Fatalf("RecoverEffect(%s) after attempt-2 claim = %#v, %v; want wait", recovery.OperationKey, decision, err)
		}
	}
	preparations, dispatches, _, _ := c.transitions()
	c.store.mu.Lock()
	claims := c.store.dispatchStartTransitions
	c.store.mu.Unlock()
	if preparations != 1 || dispatches != 2 || claims != 2 {
		t.Fatalf("retry/dispatch/claim transitions = %d/%d/%d, want 1/2/2", preparations, dispatches, claims)
	}
	c.ledger.mu.Lock()
	last := c.ledger.lookups[len(c.ledger.lookups)-1]
	c.ledger.mu.Unlock()
	if last.DispatchAttempt != 2 {
		t.Fatalf("recovery consulted attempt %d, want 2", last.DispatchAttempt)
	}
}

// A blocked confirm effect created from a closed claim is resolved through the
// ordinary confirmation paths: a user-confirmed retry reserves attempt 2 and
// an abort closes it as interrupted.
func TestClaimedDispatchStartBlockedConfirmationResolves(t *testing.T) {
	t.Parallel()
	for index, abort := range []bool{false, true} {
		t.Run(fmt.Sprintf("abort=%t", abort), func(t *testing.T) {
			t.Parallel()
			base := time.Unix(1_900_300_000+int64(index)*1_000, 0).UTC()
			c := newClaimedStartCase(t, base, ReplayConfirm, LedgerUnknown)
			recoveryNow := c.dispatch.Deadline.Add(DispatchStartGrace)
			c.setStoreClock(recoveryNow)
			blocked, err := c.coordinator.RecoverEffect(context.Background(), baseRecoveryRequest(recoveryNow, "claimed-start-block"))
			if err != nil || blocked.Action != RecoveryNeedsConfirmation {
				t.Fatalf("RecoverEffect() = %#v, %v", blocked, err)
			}
			request := baseRecoveryRequest(recoveryNow.Add(time.Second), "claimed-start-confirmed")
			want := RecoveryReplay
			if abort {
				c.abort()
				want = RecoverySettleInterrupted
			} else {
				request.UserConfirmed = true
			}
			decision, err := c.coordinator.RecoverEffect(context.Background(), request)
			if err != nil || decision.Action != want {
				t.Fatalf("resolution = %#v, %v; want %s", decision, err, want)
			}
			if !abort && (decision.DispatchPermit == nil || decision.DispatchPermit.DispatchAttempt != 2) {
				t.Fatalf("confirmed retry permit = %#v", decision.DispatchPermit)
			}
		})
	}
}

// A committed or failed terminal fact keeps deciding recovery after the grace.
func TestClaimedDispatchStartTerminalFactsStillWinAfterGrace(t *testing.T) {
	t.Parallel()
	for index, test := range []struct {
		status LedgerStatus
		want   RecoveryAction
	}{
		{status: LedgerCommitted, want: RecoverySettleOnly},
		{status: LedgerFailed, want: RecoverySettleFailed},
	} {
		t.Run(string(test.status), func(t *testing.T) {
			t.Parallel()
			base := time.Unix(1_900_400_000+int64(index)*1_000, 0).UTC()
			c := newClaimedStartCase(t, base, ReplayNever, LedgerAbsent)
			c.ledger.mu.Lock()
			c.ledger.lookup = nil
			c.ledger.record = committedRecord()
			if test.status == LedgerFailed {
				c.ledger.record.Status = LedgerFailed
				c.ledger.record.ExternalCommitID = identity.ID{}
				c.ledger.record.ResultRef = identity.ID{}
			}
			c.ledger.mu.Unlock()
			recoveryNow := c.dispatch.Deadline.Add(DispatchStartGrace).Add(time.Hour)
			c.setStoreClock(recoveryNow)
			decision, err := c.coordinator.RecoverEffect(context.Background(), baseRecoveryRequest(recoveryNow, "claimed-start-terminal"))
			if err != nil || decision.Action != test.want {
				t.Fatalf("RecoverEffect() = %#v, %v; want %s", decision, err, test.want)
			}
			_, _, settlements, blocks := c.transitions()
			if blocks != 0 || test.status == LedgerFailed && settlements != 1 || test.status == LedgerCommitted && settlements != 0 {
				t.Fatalf("settle/block transitions = %d/%d", settlements, blocks)
			}
		})
	}
}

// A committed fact that arrives after the claimed attempt was closed never
// reopens the settled effect, and one for a superseded attempt is fenced off.
func TestClaimedDispatchStartLateCommitDoesNotReopenClosedAttempt(t *testing.T) {
	t.Parallel()
	for index, policy := range []ReplayPolicy{ReplayNever, ReplayIdempotencyKey} {
		t.Run(string(policy), func(t *testing.T) {
			t.Parallel()
			base := time.Unix(1_900_500_000+int64(index)*1_000, 0).UTC()
			c := newClaimedStartCase(t, base, policy, LedgerUnknown)
			recoveryNow := c.dispatch.Deadline.Add(DispatchStartGrace)
			c.setStoreClock(recoveryNow)
			closed, err := c.coordinator.RecoverEffect(context.Background(), baseRecoveryRequest(recoveryNow, "claimed-start-close"))
			if err != nil || closed.Action != map[ReplayPolicy]RecoveryAction{ReplayNever: RecoverySettleInterrupted, ReplayIdempotencyKey: RecoveryReplay}[policy] {
				t.Fatalf("RecoverEffect() = %#v, %v", closed, err)
			}
			before := c.effect()
			c.ledger.mu.Lock()
			c.ledger.lookup = nil
			c.ledger.record = committedRecord()
			c.ledger.mu.Unlock()
			late := recoveryNow.Add(time.Minute)
			_, err = c.coordinator.ConfirmExternalCommit(context.Background(), ConfirmationRequest{
				Authority: baseAuthority(late), Now: late, EffectID: effectID, InvocationID: invocationID, RequestDigest: digest(2),
				Service: ServiceExecutor, Operation: "run", DispatchAttempt: 1, ProviderRequestID: mustID(identity.Request, "R"),
				OperationKey: "late-commit", OperationDigest: digest(162),
			})
			wantErr := ErrInvalidEffectState
			if policy == ReplayIdempotencyKey {
				wantErr = ErrFenceMismatch
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("late ConfirmExternalCommit() error = %v, want %v", err, wantErr)
			}
			if policy == ReplayNever {
				decision, err := c.coordinator.RecoverEffect(context.Background(), baseRecoveryRequest(late, "late-recovery"))
				if err != nil || decision.Action != RecoveryNone {
					t.Fatalf("RecoverEffect() after late commit = %#v, %v; want none", decision, err)
				}
			}
			after := c.effect()
			c.store.mu.Lock()
			externals := c.store.markExternalTransitions
			c.store.mu.Unlock()
			if externals != 0 || after.State != before.State || after.DispatchAttempt != before.DispatchAttempt || after.ExternalCommitID != (identity.ID{}) {
				t.Fatalf("late commit changed the closed effect: %d external transitions, %+v -> %+v", externals, before, after)
			}
		})
	}
}

// The coordinator and the Session store must agree on when a claimed attempt
// may be closed; the store re-checks it with its own clock.
func TestDispatchStartGraceMatchesSessionStore(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile(filepath.Join("..", "..", "workers", "state-app", "src", "session", "types.ts"))
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`(?m)^export const SESSION_DISPATCH_START_GRACE_MS = ([0-9_ *]+);$`).FindSubmatch(source)
	if match == nil {
		t.Fatal("SESSION_DISPATCH_START_GRACE_MS is not a plain integer product")
	}
	product := int64(1)
	for _, factor := range strings.Split(string(match[1]), "*") {
		value, err := strconv.ParseInt(strings.ReplaceAll(strings.TrimSpace(factor), "_", ""), 10, 64)
		if err != nil {
			t.Fatalf("factor %q: %v", factor, err)
		}
		product *= value
	}
	if product != DispatchStartGrace.Milliseconds() || DispatchStartGrace <= maximumDispatchStartTimeout {
		t.Fatalf("Session store grace = %dms, coordinator grace = %s", product, DispatchStartGrace)
	}
}

// A retry decision and the exact replay of its operation must name the same
// attempt: the reserved one that the dispatch permit carries. The first
// response used to name the attempt that was being closed instead.
func TestRecoveryReplayDecisionNamesTheReservedAttemptOnEveryResponse(t *testing.T) {
	t.Parallel()
	for index, policy := range []ReplayPolicy{ReplaySafe, ReplayIdempotencyKey, ReplayConfirm} {
		t.Run(string(policy), func(t *testing.T) {
			t.Parallel()
			base := time.Unix(1_900_400_000+int64(index)*1_000, 0).UTC()
			c := newClaimedStartCase(t, base, policy, LedgerAbsent)
			recoveryNow := c.dispatch.Deadline.Add(DispatchStartGrace)
			c.setStoreClock(recoveryNow)
			request := baseRecoveryRequest(recoveryNow, "reserve-retry")
			if policy == ReplayConfirm {
				// A confirm effect is blocked first; the confirmed retry reserves.
				if blocked, err := c.coordinator.RecoverEffect(context.Background(), baseRecoveryRequest(recoveryNow, "block")); err != nil || blocked.Action != RecoveryNeedsConfirmation {
					t.Fatalf("RecoverEffect() = %#v, %v", blocked, err)
				}
				request.UserConfirmed = true
			}
			first, err := c.coordinator.RecoverEffect(context.Background(), request)
			if err != nil || first.Action != RecoveryReplay || first.DispatchPermit == nil || first.DispatchPermit.DispatchAttempt != 2 {
				t.Fatalf("RecoverEffect() = %#v, %v", first, err)
			}
			replayed, err := c.coordinator.RecoverEffect(context.Background(), request)
			if err != nil || replayed.Action != RecoveryReplay || replayed.DispatchPermit == nil {
				t.Fatalf("replayed RecoverEffect() = %#v, %v", replayed, err)
			}
			if first.DispatchAttempt != 2 || replayed.DispatchAttempt != first.DispatchAttempt {
				t.Fatalf("decision attempts = %d then %d, want the reserved attempt 2 both times", first.DispatchAttempt, replayed.DispatchAttempt)
			}
		})
	}
}
