package turncontrol

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/stateappbroker"
	"github.com/hancomac/circulusd/internal/stateappclient"
)

// fakeOwner replays the original receipt for a repeated operation key, as the
// Session broker does, and records every call in order.
// fakeOwner mirrors the state owner's abort rules: the first request-abort key
// is the audited cause and replays its receipt, another key is refused with
// the sentinel the Go store maps FAILED_PRECONDITION to, and finalize replays
// by its operation key.
type fakeOwner struct {
	mu        sync.Mutex
	log       *[]string
	requested stateappbroker.TurnAbortStatus
	finalize  []error // consumed per non-replayed finalize attempt
	receipts  map[string]stateappbroker.TurnAbortReceipt
	reasons   []string

	requestKey string                 // operation key of the recorded request
	requestErr error                  // refuses every request-abort when set
	turn       identity.ID            // turn whose abort is recorded
	terminal   bool                   // the recorded turn is no longer active
	effect     *broker.EffectSnapshot // active effect shown by ReadTurn
	unrecorded bool                   // ReadTurn shows the turn without an abort
	readErr    error
}

func (owner *fakeOwner) record(entry string) {
	owner.mu.Lock()
	defer owner.mu.Unlock()
	*owner.log = append(*owner.log, entry)
}

func (owner *fakeOwner) RequestTurnAbort(_ context.Context, command stateappbroker.RequestTurnAbortCommand) (stateappbroker.TurnAbortReceipt, error) {
	owner.record("request:" + command.OperationKey)
	owner.mu.Lock()
	defer owner.mu.Unlock()
	owner.reasons = append(owner.reasons, command.Reason)
	if receipt, ok := owner.receipts[command.OperationKey]; ok {
		return receipt, nil
	}
	if owner.requestErr != nil {
		return stateappbroker.TurnAbortReceipt{}, owner.requestErr
	}
	if owner.requestKey != "" {
		// "abort was already requested": the first request is not replaced.
		return stateappbroker.TurnAbortReceipt{}, broker.ErrInvalidEffectState
	}
	receipt := stateappbroker.TurnAbortReceipt{TurnID: command.TurnID, Status: owner.requested, EventSequence: 10, Durable: true}
	owner.receipts[command.OperationKey] = receipt
	owner.requestKey, owner.turn = command.OperationKey, command.TurnID
	owner.terminal = owner.requested == stateappbroker.TurnAbortAborted || owner.requested == stateappbroker.TurnAbortQueued
	return receipt, nil
}

func (owner *fakeOwner) FinalizeTurnAbort(_ context.Context, command stateappbroker.FinalizeTurnAbortCommand) (stateappbroker.TurnAbortReceipt, error) {
	owner.record("finalize:" + command.OperationKey)
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if receipt, ok := owner.receipts[command.OperationKey]; ok {
		return receipt, nil
	}
	if owner.terminal || owner.turn != command.TurnID {
		return stateappbroker.TurnAbortReceipt{}, &stateappclient.RemoteError{Code: "NOT_FOUND"}
	}
	if len(owner.finalize) > 0 {
		err := owner.finalize[0]
		owner.finalize = owner.finalize[1:]
		if err != nil {
			return stateappbroker.TurnAbortReceipt{}, err
		}
	}
	receipt := stateappbroker.TurnAbortReceipt{TurnID: command.TurnID, Status: stateappbroker.TurnAbortAborted, EventSequence: 11, Durable: true}
	owner.receipts[command.OperationKey] = receipt
	owner.terminal = true
	return receipt, nil
}

func (owner *fakeOwner) ReadTurn(_ context.Context, session identity.ID) (broker.TurnSnapshot, error) {
	owner.record("read:" + session.String())
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.readErr != nil {
		return broker.TurnSnapshot{}, owner.readErr
	}
	snapshot := broker.TurnSnapshot{SessionID: session, EventSequence: 12}
	if owner.turn != (identity.ID{}) && !owner.terminal {
		snapshot.TurnID, snapshot.Active, snapshot.AbortRequested = owner.turn, true, !owner.unrecorded
		if owner.effect != nil {
			effect := *owner.effect
			snapshot.ActiveEffect = &effect
		}
	}
	return snapshot, nil
}

type stopperFunc func(context.Context, identity.ID) error

func (stop stopperFunc) StopTurn(ctx context.Context, turn identity.ID) error { return stop(ctx, turn) }

func newOwner(status stateappbroker.TurnAbortStatus) (*fakeOwner, *[]string) {
	log := &[]string{}
	return &fakeOwner{log: log, requested: status, receipts: map[string]stateappbroker.TurnAbortReceipt{}}, log
}

func recordingStopper(owner *fakeOwner) RuntimeStopper {
	return stopperFunc(func(_ context.Context, turn identity.ID) error {
		owner.record("stop:" + turn.String())
		return nil
	})
}

func TestAbortRequestsThenStopsThenFinalizesAndIsIdempotentOnRetry(t *testing.T) {
	turn := testID(t, identity.Turn, "A")
	owner, log := newOwner(stateappbroker.TurnAbortActive)
	request := AbortRequest{SessionID: testID(t, identity.Session, "S"), TurnID: turn, IdempotencyKey: "public-key-1", Reason: "user_cancelled"}
	first, err := Abort(context.Background(), owner, recordingStopper(owner), request)
	if err != nil || first.Status != stateappbroker.TurnAbortAborted {
		t.Fatalf("Abort = %+v, %v", first, err)
	}
	retry, err := Abort(context.Background(), owner, recordingStopper(owner), request)
	if err != nil || retry != first {
		t.Fatalf("retried Abort = %+v, %v; want %+v", retry, err, first)
	}
	once := []string{"request:turn-abort-request:public-key-1", "stop:" + turn.String(), "finalize:turn-abort-finalize:" + turn.String()}
	if want := append(append([]string{}, once...), once...); !reflect.DeepEqual(*log, want) {
		t.Fatalf("calls = %v, want %v", *log, want)
	}
	if !reflect.DeepEqual(owner.reasons, []string{"user_cancelled", "user_cancelled"}) {
		t.Fatalf("reasons = %v", owner.reasons)
	}
}

func TestAbortStopsTheRunningTurnBeforeFinalizing(t *testing.T) {
	harness := startTurn(t)
	ctx := harness.ctx(t)
	owner, log := newOwner(stateappbroker.TurnAbortActive)
	// The stopper records only once Run itself has returned.
	stopper := stopperFunc(func(stopCtx context.Context, turn identity.ID) error {
		err := harness.runner.StopTurn(stopCtx, turn)
		if runErr := <-harness.result; !errors.Is(runErr, ErrTurnAborted) {
			t.Errorf("Run = %v", runErr)
		}
		owner.record("stopped")
		return err
	})
	receipt, err := Abort(context.Background(), owner, stopper, AbortRequest{SessionID: testID(t, identity.Session, "S"), TurnID: harness.turn, IdempotencyKey: "k", Reason: "user_cancelled"})
	if err != nil || receipt.Status != stateappbroker.TurnAbortAborted || !errors.Is(context.Cause(ctx), ErrTurnAborted) {
		t.Fatalf("Abort = %+v, %v; cause %v", receipt, err, context.Cause(ctx))
	}
	if want := []string{"request:turn-abort-request:k", "stopped", "finalize:turn-abort-finalize:" + harness.turn.String()}; !reflect.DeepEqual(*log, want) {
		t.Fatalf("calls = %v, want %v", *log, want)
	}
	harness.renewer.none(t)
}

func TestAbortOfAQueuedTurnNeitherStopsNorFinalizes(t *testing.T) {
	turn := testID(t, identity.Turn, "A")
	owner, log := newOwner(stateappbroker.TurnAbortQueued)
	receipt, err := Abort(context.Background(), owner, recordingStopper(owner), AbortRequest{SessionID: testID(t, identity.Session, "S"), TurnID: turn, IdempotencyKey: "k", Reason: "user_cancelled"})
	if err != nil || receipt.Status != stateappbroker.TurnAbortQueued {
		t.Fatalf("Abort = %+v, %v", receipt, err)
	}
	if want := []string{"request:turn-abort-request:k"}; !reflect.DeepEqual(*log, want) {
		t.Fatalf("calls = %v", *log)
	}
}

func TestAbortThatTerminatesAtRequestStillStopsLocalExecution(t *testing.T) {
	turn := testID(t, identity.Turn, "A")
	owner, log := newOwner(stateappbroker.TurnAbortAborted)
	receipt, err := Abort(context.Background(), owner, recordingStopper(owner), AbortRequest{SessionID: testID(t, identity.Session, "S"), TurnID: turn, IdempotencyKey: "k", Reason: "user_cancelled"})
	if err != nil || receipt.Status != stateappbroker.TurnAbortAborted {
		t.Fatalf("Abort = %+v, %v", receipt, err)
	}
	if want := []string{"request:turn-abort-request:k", "stop:" + turn.String()}; !reflect.DeepEqual(*log, want) {
		t.Fatalf("calls = %v", *log)
	}
}

func TestAbortWithAnUnsettledEffectStaysPendingUntilARetryCanFinalize(t *testing.T) {
	turn := testID(t, identity.Turn, "A")
	owner, log := newOwner(stateappbroker.TurnAbortNeedsConfirmation)
	owner.finalize = []error{broker.ErrInvalidEffectState}
	owner.effect = &broker.EffectSnapshot{State: broker.EffectBlocked}
	request := AbortRequest{SessionID: testID(t, identity.Session, "S"), TurnID: turn, IdempotencyKey: "k", Reason: "user_cancelled"}
	pending, err := Abort(context.Background(), owner, recordingStopper(owner), request)
	if err != nil || pending.Status != stateappbroker.TurnAbortNeedsConfirmation {
		t.Fatalf("Abort = %+v, %v", pending, err)
	}
	done, err := Abort(context.Background(), owner, recordingStopper(owner), request)
	if err != nil || done.Status != stateappbroker.TurnAbortAborted {
		t.Fatalf("retried Abort = %+v, %v", done, err)
	}
	// The refused finalize is followed by one owner read that confirms the
	// unsettled effect; the retry then finalizes under the same turn key.
	if len(*log) != 7 || (*log)[2] != "finalize:turn-abort-finalize:"+turn.String() || (*log)[3] != "read:"+request.SessionID.String() || (*log)[6] != (*log)[2] {
		t.Fatalf("calls = %v", *log)
	}
}

func TestAbortDoesNotFinalizeWhenTheRuntimeDidNotStop(t *testing.T) {
	turn := testID(t, identity.Turn, "A")
	owner, log := newOwner(stateappbroker.TurnAbortActive)
	stopErr := errors.New("runtime still stopping")
	_, err := Abort(context.Background(), owner, stopperFunc(func(context.Context, identity.ID) error { return stopErr }), AbortRequest{SessionID: testID(t, identity.Session, "S"), TurnID: turn, IdempotencyKey: "k", Reason: "user_cancelled"})
	if !errors.Is(err, stopErr) {
		t.Fatalf("Abort = %v", err)
	}
	if want := []string{"request:turn-abort-request:k"}; !reflect.DeepEqual(*log, want) {
		t.Fatalf("calls = %v", *log)
	}
}

func TestAbortRejectsInvalidRequests(t *testing.T) {
	turn := testID(t, identity.Turn, "A")
	owner, _ := newOwner(stateappbroker.TurnAbortActive)
	stopper := recordingStopper(owner)
	for name, call := range map[string]func() error{
		"no key": func() error {
			_, err := Abort(context.Background(), owner, stopper, AbortRequest{SessionID: testID(t, identity.Session, "S"), TurnID: turn, Reason: "r"})
			return err
		},
		"no session": func() error {
			_, err := Abort(context.Background(), owner, stopper, AbortRequest{TurnID: turn, IdempotencyKey: "k", Reason: "r"})
			return err
		},
		"not a turn": func() error {
			_, err := Abort(context.Background(), owner, stopper, AbortRequest{SessionID: testID(t, identity.Session, "S"), TurnID: testID(t, identity.Session, "A"), IdempotencyKey: "k", Reason: "r"})
			return err
		},
		"nil owner": func() error {
			_, err := Abort(context.Background(), (*stateappbroker.Store)(nil), stopper, AbortRequest{SessionID: testID(t, identity.Session, "S"), TurnID: turn, IdempotencyKey: "k", Reason: "r"})
			return err
		},
		"nil stopper": func() error {
			_, err := Abort(context.Background(), owner, (*Runner)(nil), AbortRequest{SessionID: testID(t, identity.Session, "S"), TurnID: turn, IdempotencyKey: "k", Reason: "r"})
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: Abort = %v", name, err)
		}
	}
}

// The owner keeps the first request-abort as the audited cause and refuses
// another operation key. An abort that was recorded but then failed to stop
// or finalize must still be completable by a request under a new key.
func TestAbortUnderANewKeyCompletesAnAbortAnotherRequestRecorded(t *testing.T) {
	turn, session := testID(t, identity.Turn, "A"), testID(t, identity.Session, "S")
	owner, log := newOwner(stateappbroker.TurnAbortActive)
	stopErr := errors.New("runtime still stopping")
	first := AbortRequest{SessionID: session, TurnID: turn, IdempotencyKey: "key-a", Reason: "user_cancelled"}
	if _, err := Abort(context.Background(), owner, stopperFunc(func(context.Context, identity.ID) error { return stopErr }), first); !errors.Is(err, stopErr) {
		t.Fatalf("first Abort = %v", err)
	}
	second := AbortRequest{SessionID: session, TurnID: turn, IdempotencyKey: "key-b", Reason: "user_cancelled"}
	receipt, err := Abort(context.Background(), owner, recordingStopper(owner), second)
	if err != nil || receipt.Status != stateappbroker.TurnAbortAborted || receipt.TurnID != turn || !receipt.Durable {
		t.Fatalf("Abort under a new key = %+v, %v", receipt, err)
	}
	want := []string{
		"request:turn-abort-request:key-a",
		"request:turn-abort-request:key-b", "read:" + session.String(), "stop:" + turn.String(), "finalize:turn-abort-finalize:" + turn.String(),
	}
	if !reflect.DeepEqual(*log, want) {
		t.Fatalf("calls = %v, want %v", *log, want)
	}
	// Either key now replays the terminal result.
	for _, request := range []AbortRequest{first, second} {
		replayed, err := Abort(context.Background(), owner, recordingStopper(owner), request)
		if err != nil || replayed != receipt {
			t.Fatalf("Abort(%s) after finalize = %+v, %v; want %+v", request.IdempotencyKey, replayed, err, receipt)
		}
	}
}

func TestAbortUnderANewKeyReportsAPendingAbortFromTheOwnerSnapshot(t *testing.T) {
	turn, session := testID(t, identity.Turn, "A"), testID(t, identity.Session, "S")
	for status, effect := range map[stateappbroker.TurnAbortStatus]broker.EffectState{
		stateappbroker.TurnAbortActive:            broker.EffectDispatched,
		stateappbroker.TurnAbortNeedsConfirmation: broker.EffectBlocked,
	} {
		owner, _ := newOwner(status)
		owner.effect = &broker.EffectSnapshot{State: effect}
		owner.finalize = []error{broker.ErrInvalidEffectState, broker.ErrInvalidEffectState}
		if _, err := Abort(context.Background(), owner, recordingStopper(owner), AbortRequest{SessionID: session, TurnID: turn, IdempotencyKey: "key-a", Reason: "r"}); err != nil {
			t.Fatalf("%s: first Abort = %v", status, err)
		}
		pending, err := Abort(context.Background(), owner, recordingStopper(owner), AbortRequest{SessionID: session, TurnID: turn, IdempotencyKey: "key-b", Reason: "r"})
		if err != nil || pending.Status != status || pending.TurnID != turn || pending.SessionID != session || pending.Durable {
			t.Fatalf("%s: Abort under a new key = %+v, %v", status, pending, err)
		}
		done, err := Abort(context.Background(), owner, recordingStopper(owner), AbortRequest{SessionID: session, TurnID: turn, IdempotencyKey: "key-c", Reason: "r"})
		if err != nil || done.Status != stateappbroker.TurnAbortAborted {
			t.Fatalf("%s: Abort once the effect settled = %+v, %v", status, done, err)
		}
	}
}

// A refused request-abort is carried on only when the owner shows the abort
// recorded. Any other refusal must not stop a turn that keeps running.
func TestAbortDoesNotStopATurnWhoseAbortTheOwnerDidNotRecord(t *testing.T) {
	turn, session := testID(t, identity.Turn, "A"), testID(t, identity.Session, "S")
	request := AbortRequest{SessionID: session, TurnID: turn, IdempotencyKey: "k", Reason: "r"}
	for name, prepare := range map[string]func(*fakeOwner){
		"active without abort": func(owner *fakeOwner) { owner.turn, owner.unrecorded = turn, true },
		"owner read fails":     func(owner *fakeOwner) { owner.turn, owner.readErr = turn, stateappclient.ErrTransport },
		"turn not active":      func(*fakeOwner) {},
	} {
		owner, log := newOwner(stateappbroker.TurnAbortActive)
		owner.requestErr = broker.ErrInvalidEffectState
		prepare(owner)
		if _, err := Abort(context.Background(), owner, recordingStopper(owner), request); !errors.Is(err, broker.ErrInvalidEffectState) {
			t.Fatalf("%s: Abort = %v", name, err)
		}
		for _, entry := range *log {
			if entry == "stop:"+turn.String() {
				t.Fatalf("%s: stopped a turn without a recorded abort: %v", name, *log)
			}
		}
	}
}

// The sentinel a refused finalize maps to also covers refusals other than an
// unsettled effect. Only the unsettled effect leaves the abort pending.
func TestAbortReportsAFinalizeRefusalThatIsNotAnUnsettledEffect(t *testing.T) {
	turn, session := testID(t, identity.Turn, "A"), testID(t, identity.Session, "S")
	request := AbortRequest{SessionID: session, TurnID: turn, IdempotencyKey: "k", Reason: "r"}
	for name, effect := range map[string]*broker.EffectSnapshot{
		"no active effect":       nil,
		"effect already settled": {State: broker.EffectSettled},
	} {
		owner, _ := newOwner(stateappbroker.TurnAbortActive)
		owner.effect = effect
		owner.finalize = []error{broker.ErrInvalidEffectState}
		receipt, err := Abort(context.Background(), owner, recordingStopper(owner), request)
		if !errors.Is(err, broker.ErrInvalidEffectState) || receipt.Status != stateappbroker.TurnAbortActive {
			t.Fatalf("%s: Abort = %+v, %v; want the finalize refusal", name, receipt, err)
		}
	}
}
