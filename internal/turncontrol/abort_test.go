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
)

// fakeOwner replays the original receipt for a repeated operation key, as the
// Session broker does, and records every call in order.
type fakeOwner struct {
	mu        sync.Mutex
	log       *[]string
	requested stateappbroker.TurnAbortStatus
	finalize  []error // consumed per non-replayed finalize attempt
	receipts  map[string]stateappbroker.TurnAbortReceipt
	reasons   []string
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
	receipt := stateappbroker.TurnAbortReceipt{TurnID: command.TurnID, Status: owner.requested, EventSequence: 10, Durable: true}
	owner.receipts[command.OperationKey] = receipt
	return receipt, nil
}

func (owner *fakeOwner) FinalizeTurnAbort(_ context.Context, command stateappbroker.FinalizeTurnAbortCommand) (stateappbroker.TurnAbortReceipt, error) {
	owner.record("finalize:" + command.OperationKey)
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if receipt, ok := owner.receipts[command.OperationKey]; ok {
		return receipt, nil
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
	return receipt, nil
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
	request := AbortRequest{TurnID: turn, IdempotencyKey: "public-key-1", Reason: "user_cancelled"}
	first, err := Abort(context.Background(), owner, recordingStopper(owner), request)
	if err != nil || first.Status != stateappbroker.TurnAbortAborted {
		t.Fatalf("Abort = %+v, %v", first, err)
	}
	retry, err := Abort(context.Background(), owner, recordingStopper(owner), request)
	if err != nil || retry != first {
		t.Fatalf("retried Abort = %+v, %v; want %+v", retry, err, first)
	}
	once := []string{"request:turn-abort-request:public-key-1", "stop:" + turn.String(), "finalize:turn-abort-finalize:public-key-1"}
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
	receipt, err := Abort(context.Background(), owner, stopper, AbortRequest{TurnID: harness.turn, IdempotencyKey: "k", Reason: "user_cancelled"})
	if err != nil || receipt.Status != stateappbroker.TurnAbortAborted || !errors.Is(context.Cause(ctx), ErrTurnAborted) {
		t.Fatalf("Abort = %+v, %v; cause %v", receipt, err, context.Cause(ctx))
	}
	if want := []string{"request:turn-abort-request:k", "stopped", "finalize:turn-abort-finalize:k"}; !reflect.DeepEqual(*log, want) {
		t.Fatalf("calls = %v, want %v", *log, want)
	}
	harness.renewer.none(t)
}

func TestAbortOfAQueuedTurnNeitherStopsNorFinalizes(t *testing.T) {
	turn := testID(t, identity.Turn, "A")
	owner, log := newOwner(stateappbroker.TurnAbortQueued)
	receipt, err := Abort(context.Background(), owner, recordingStopper(owner), AbortRequest{TurnID: turn, IdempotencyKey: "k", Reason: "user_cancelled"})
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
	receipt, err := Abort(context.Background(), owner, recordingStopper(owner), AbortRequest{TurnID: turn, IdempotencyKey: "k", Reason: "user_cancelled"})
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
	request := AbortRequest{TurnID: turn, IdempotencyKey: "k", Reason: "user_cancelled"}
	pending, err := Abort(context.Background(), owner, recordingStopper(owner), request)
	if err != nil || pending.Status != stateappbroker.TurnAbortNeedsConfirmation {
		t.Fatalf("Abort = %+v, %v", pending, err)
	}
	done, err := Abort(context.Background(), owner, recordingStopper(owner), request)
	if err != nil || done.Status != stateappbroker.TurnAbortAborted {
		t.Fatalf("retried Abort = %+v, %v", done, err)
	}
	if len(*log) != 6 || (*log)[2] != "finalize:turn-abort-finalize:k" || (*log)[5] != (*log)[2] {
		t.Fatalf("calls = %v", *log)
	}
}

func TestAbortDoesNotFinalizeWhenTheRuntimeDidNotStop(t *testing.T) {
	turn := testID(t, identity.Turn, "A")
	owner, log := newOwner(stateappbroker.TurnAbortActive)
	stopErr := errors.New("runtime still stopping")
	_, err := Abort(context.Background(), owner, stopperFunc(func(context.Context, identity.ID) error { return stopErr }), AbortRequest{TurnID: turn, IdempotencyKey: "k", Reason: "user_cancelled"})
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
			_, err := Abort(context.Background(), owner, stopper, AbortRequest{TurnID: turn, Reason: "r"})
			return err
		},
		"not a turn": func() error {
			_, err := Abort(context.Background(), owner, stopper, AbortRequest{TurnID: testID(t, identity.Session, "A"), IdempotencyKey: "k", Reason: "r"})
			return err
		},
		"nil owner": func() error {
			_, err := Abort(context.Background(), (*stateappbroker.Store)(nil), stopper, AbortRequest{TurnID: turn, IdempotencyKey: "k", Reason: "r"})
			return err
		},
		"nil stopper": func() error {
			_, err := Abort(context.Background(), owner, (*Runner)(nil), AbortRequest{TurnID: turn, IdempotencyKey: "k", Reason: "r"})
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: Abort = %v", name, err)
		}
	}
}
