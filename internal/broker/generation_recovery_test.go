package broker

import (
	"errors"
	"testing"
	"time"
)

func TestRecoveryUsesCurrentCallerAndHistoricalEffectGenerations(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_900_000_600, 0).UTC()
	for _, rotation := range []string{"turn lease", "placement", "sandbox", "authorization", "all"} {
		for _, state := range []EffectState{EffectPrepared, EffectDispatched, EffectExternallyCommitted} {
			t.Run(rotation+"/"+string(state), func(t *testing.T) {
				snapshot := baseSnapshot(now)
				snapshot.ActiveEffect = baseEffect(state)
				original := snapshot.Generations
				if rotation == "turn lease" || rotation == "all" {
					snapshot.Generations.TurnLease++
				}
				if rotation == "placement" || rotation == "all" {
					snapshot.Generations.Placement++
				}
				if rotation == "sandbox" || rotation == "all" {
					snapshot.Generations.Sandbox++
				}
				if rotation == "authorization" || rotation == "all" {
					snapshot.Generations.Authorization++
				}
				if state == EffectPrepared {
					// Session invalidates the prior opaque reservation at takeover.
					snapshot.ActiveEffect.Generations = snapshot.Generations
					snapshot.ActiveEffect.PreparationPermit = nil
				}
				store := newFakeStore(snapshot)
				ledger := &fakeLedger{record: routedRecord(LedgerInflight)}
				coordinator := mustCoordinator(t, store, ledger)
				request := baseRecoveryRequest(now, "takeover")
				request.Authority.Generations = snapshot.Generations
				decision, err := coordinator.RecoverEffect(t.Context(), request)
				want := map[EffectState]RecoveryAction{EffectPrepared: RecoveryDispatch, EffectDispatched: RecoveryWaitExternal, EffectExternallyCommitted: RecoverySettleOnly}[state]
				if err != nil || decision.Action != want {
					t.Fatalf("current executor recovery = %+v, %v; want %s", decision, err, want)
				}
				if state == EffectPrepared {
					if decision.PreparationPermit == nil || decision.PreparationPermit.Generations != snapshot.Generations || decision.PreparationPermit.DispatchAttempt != 1 || store.prepareRetryTransitions != 1 || store.markDispatchTransitions != 0 {
						t.Fatal("takeover failed to issue one fresh nondispatched current-generation permit")
					}
				} else if state == EffectDispatched {
					if len(ledger.lookups) != 1 || ledger.lookups[0].DispatchAttempt != 1 || ledger.lookups[0].ProviderRequestID != snapshot.ActiveEffect.LastDispatch.ProviderRequestID {
						t.Fatal("historical invocation was not queried exactly")
					}
				} else if len(ledger.lookups) != 0 {
					t.Fatal("externally committed effect repeated a ledger operation")
				}
				request.Authority.Generations = original
				request.OperationKey = "stale-executor"
				if _, err := coordinator.RecoverEffect(t.Context(), request); !errors.Is(err, ErrStaleGeneration) {
					t.Fatalf("old executor = %v; want stale generation", err)
				}
			})
		}
	}
}

func TestRecoveryReadsHistoricalStartButDoesNotStartItAgainAfterTakeover(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_900_000_600, 0).UTC()
	snapshot := baseSnapshot(now)
	snapshot.ActiveEffect = baseEffect(EffectDispatched)
	request := baseDispatchRequest(now)
	permit := DispatchPermit{EffectKey: request.PreparationPermit.EffectKey, Opaque: opaque(2), TenantID: snapshot.TenantID,
		WorkspaceID: snapshot.WorkspaceID, UserID: snapshot.UserID, Service: request.Service, Operation: request.Operation,
		ReplayPolicy: snapshot.ActiveEffect.ReplayPolicy, Generations: snapshot.Generations, DispatchAttempt: 1,
		ProviderRequestID: snapshot.ActiveEffect.LastDispatch.ProviderRequestID, ProviderRouteDigest: snapshot.ActiveEffect.LastDispatch.ProviderRouteDigest,
		Deadline: snapshot.ActiveEffect.LastDispatch.Deadline, EventSequence: snapshot.EventSequence, Durable: true}
	snapshot.ActiveEffect.LastDispatch.Start = &DispatchStartPermit{Dispatch: permit, Opaque: opaque(3), CommandDigest: digest(4), EventSequence: snapshot.EventSequence, Durable: true}
	snapshot.Generations.Placement++
	store := newFakeStore(snapshot)
	coordinator := mustCoordinator(t, store, &fakeLedger{record: routedRecord(LedgerUnknown)})
	recovery := baseRecoveryRequest(now, "historical-start")
	recovery.Authority.Generations = snapshot.Generations
	decision, err := coordinator.RecoverEffect(t.Context(), recovery)
	if err != nil || decision.Action != RecoveryWaitExternal {
		t.Fatalf("historical start recovery = %+v, %v", decision, err)
	}
	if _, err := coordinator.ClaimDispatchStart(t.Context(), DispatchStartRequest{Authority: recovery.Authority, Dispatch: permit, Now: now, CommandDigest: digest(4)}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("start old-generation I/O = %v; want stale generation", err)
	}
	if store.prepareRetryTransitions != 0 || store.markDispatchTransitions != 0 {
		t.Fatal("historical start was replayed")
	}
	snapshot.ActiveEffect.LastDispatch.Start.Dispatch.Generations.Placement++
	corrupt := mustCoordinator(t, newFakeStore(snapshot), &fakeLedger{record: routedRecord(LedgerInflight)})
	if _, err := corrupt.RecoverEffect(t.Context(), recovery); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("mismatched historical start proof = %v", err)
	}
}

func TestTakeoverRequiresFreshPreparationBeforeDispatch(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_900_000_600, 0).UTC()
	snapshot := baseSnapshot(now)
	snapshot.Generations.TurnLease++
	snapshot.ActiveEffect = baseEffect(EffectPrepared)
	snapshot.ActiveEffect.Generations = snapshot.Generations
	snapshot.ActiveEffect.PreparationPermit = nil
	store := newFakeStore(snapshot)
	coordinator := mustCoordinator(t, store, nil)
	dispatch := baseDispatchRequest(now)
	dispatch.Authority.Generations = snapshot.Generations
	dispatch.PreparationPermit.Generations = snapshot.Generations
	if _, err := coordinator.AdmitDispatch(t.Context(), dispatch); !errors.Is(err, ErrInvalidEffectState) {
		t.Fatalf("admission without persisted preparation = %v", err)
	}
	recovery := baseRecoveryRequest(now, "recover-prepared")
	recovery.Authority = dispatch.Authority
	decision, err := coordinator.RecoverEffect(t.Context(), recovery)
	if err != nil || decision.PreparationPermit == nil {
		t.Fatalf("prepare under current owner = %+v, %v", decision, err)
	}
	dispatch.PreparationPermit = *decision.PreparationPermit
	permit, err := coordinator.AdmitDispatch(t.Context(), dispatch)
	if err != nil || permit.Generations != snapshot.Generations || permit.DispatchAttempt != 1 ||
		store.prepareRetryTransitions != 1 || store.markDispatchTransitions != 1 {
		t.Fatalf("dispatch after takeover = %+v, %v", permit, err)
	}
}

func TestTakeoverReconcilesHistoricalCommitOnce(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_900_000_600, 0).UTC()
	snapshot := baseSnapshot(now)
	snapshot.ActiveEffect = baseEffect(EffectDispatched)
	snapshot.Generations.Authorization++
	store := newFakeStore(snapshot)
	ledger := &fakeLedger{record: committedRecord()}
	reconciler := mustEffectReconciler(t, mustCoordinator(t, store, ledger))
	request := baseEffectReconcileRequest(now, "recover-takeover", "settle-takeover")
	if _, err := reconciler.Reconcile(t.Context(), request); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("previous owner reconciliation = %v", err)
	}
	request.Recovery.Authority.Generations = snapshot.Generations
	decision, err := reconciler.Reconcile(t.Context(), request)
	if err != nil || decision.Action != RecoverySettleOnly || decision.SettlementReceipt == nil ||
		decision.SettlementReceipt.ExternalCommitID != commitID || decision.SettlementReceipt.ResultRef != resultID ||
		decision.SettlementReceipt.DispatchAttempt != 1 || decision.SettlementReceipt.State != EffectSettled {
		t.Fatalf("reconciling historical commit = %+v, %v", decision, err)
	}
	replayed, err := reconciler.Reconcile(t.Context(), request)
	if err != nil || replayed.Action != RecoveryNone || replayed.SettlementReceipt == nil ||
		replayed.SettlementReceipt.EventSequence != decision.SettlementReceipt.EventSequence {
		t.Fatalf("settlement replay = %+v, %v", replayed, err)
	}
	if len(ledger.lookups) != 1 || store.markExternalTransitions != 1 || len(store.settlements) != 1 ||
		store.prepareRetryTransitions != 0 || store.markDispatchTransitions != 0 {
		t.Fatal("takeover repeated external work or settlement")
	}
}

func TestRecoveryRejectsDispatchFromFutureGeneration(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_900_000_600, 0).UTC()
	snapshot := baseSnapshot(now)
	snapshot.Generations.TurnLease++
	snapshot.ActiveEffect = baseEffect(EffectDispatched)
	snapshot.ActiveEffect.Generations.Sandbox++
	snapshot.ActiveEffect.LastDispatch.Generations = snapshot.ActiveEffect.Generations
	request := baseRecoveryRequest(now, "recover-invalid-history")
	request.Authority.Generations = snapshot.Generations
	ledger := &fakeLedger{record: committedRecord()}
	coordinator := mustCoordinator(t, newFakeStore(snapshot), ledger)
	if _, err := coordinator.RecoverEffect(t.Context(), request); !errors.Is(err, ErrStaleGeneration) || len(ledger.lookups) != 0 {
		t.Fatalf("recovery with a future sandbox generation = %v, lookups = %d", err, len(ledger.lookups))
	}
}

func TestTakeoverReservesOnlyNextAttemptUnderCurrentOwner(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_900_000_600, 0).UTC()
	snapshot := baseSnapshot(now)
	snapshot.ActiveEffect = baseEffect(EffectDispatched)
	snapshot.Generations.Placement++
	store := newFakeStore(snapshot)
	ledger := &fakeLedger{record: routedRecord(LedgerAbsent)}
	coordinator := mustCoordinator(t, store, ledger)
	request := baseRecoveryRequest(now, "recover-absent")
	request.Authority.Generations = snapshot.Generations
	decision, err := coordinator.RecoverEffect(t.Context(), request)
	if err != nil || decision.Action != RecoveryReplay || decision.DispatchPermit == nil ||
		decision.DispatchPermit.DispatchAttempt != 2 || decision.DispatchPermit.Generations != snapshot.Generations {
		t.Fatalf("retry of historical attempt = %+v, %v", decision, err)
	}
	replay, err := coordinator.RecoverEffect(t.Context(), request)
	if err != nil || replay.DispatchPermit == nil || !sameDispatchPermit(*decision.DispatchPermit, *replay.DispatchPermit) ||
		len(ledger.lookups) != 1 || store.prepareRetryTransitions != 1 || store.markDispatchTransitions != 1 {
		t.Fatalf("retry receipt replay = %+v, %v", replay, err)
	}
}
