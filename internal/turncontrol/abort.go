package turncontrol

import (
	"context"
	"errors"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/stateappbroker"
	"github.com/hancomac/circulusd/internal/stateappclient"
)

// TurnAborter is the owner-side abort; *stateappbroker.Store implements it.
type TurnAborter interface {
	RequestTurnAbort(context.Context, stateappbroker.RequestTurnAbortCommand) (stateappbroker.TurnAbortReceipt, error)
	FinalizeTurnAbort(context.Context, stateappbroker.FinalizeTurnAbortCommand) (stateappbroker.TurnAbortReceipt, error)
}

// RuntimeStopper stops a turn's local execution and returns only once it has
// stopped. A turn that is not executing is already stopped. *Runner
// implements it.
type RuntimeStopper interface {
	StopTurn(context.Context, identity.ID) error
}

type AbortRequest struct {
	TurnID identity.ID
	// IdempotencyKey identifies one abort request, such as the public
	// Idempotency-Key. A retry with the same key replays the owner's receipts.
	IdempotencyKey string
	Reason         string
}

// Abort relays an abort of an active or queued turn, following SPEC §34.4:
// the owner records the abort first, local execution is stopped next, and the
// abort is then finalized. The returned receipt's Status is:
//
//   - TurnAbortQueued: the queued turn is cancelled; it never ran here.
//   - TurnAbortAborted: the turn is terminal.
//   - TurnAbortActive or TurnAbortNeedsConfirmation: the abort is recorded and
//     execution here is stopped, but the active effect is not settled yet
//     (SPEC §35.7). Call Abort again with the same request once it is.
//
// Every step is idempotent, so Abort may be retried after any failure.
func Abort(ctx context.Context, aborter TurnAborter, stopper RuntimeStopper, request AbortRequest) (stateappbroker.TurnAbortReceipt, error) {
	if ctx == nil || isNil(aborter) || isNil(stopper) || request.TurnID.Kind() != identity.Turn || request.IdempotencyKey == "" {
		return stateappbroker.TurnAbortReceipt{}, ErrInvalidRequest
	}
	requested, err := aborter.RequestTurnAbort(ctx, stateappbroker.RequestTurnAbortCommand{
		TurnID: request.TurnID, OperationKey: "turn-abort-request:" + request.IdempotencyKey, Reason: request.Reason,
	})
	if err != nil {
		return stateappbroker.TurnAbortReceipt{}, err
	}
	switch requested.Status {
	case stateappbroker.TurnAbortQueued:
		return requested, nil
	case stateappbroker.TurnAbortAborted, stateappbroker.TurnAbortActive, stateappbroker.TurnAbortNeedsConfirmation:
	default:
		return stateappbroker.TurnAbortReceipt{}, stateappclient.ErrInvalidResponse
	}
	// The owner already refuses new admissions; stop what still runs here,
	// including an engine step of a turn the request itself made terminal.
	if err := stopper.StopTurn(ctx, request.TurnID); err != nil {
		return requested, err
	}
	if requested.Status == stateappbroker.TurnAbortAborted {
		return requested, nil
	}
	finalized, err := aborter.FinalizeTurnAbort(ctx, stateappbroker.FinalizeTurnAbortCommand{
		TurnID: request.TurnID, OperationKey: "turn-abort-finalize:" + request.IdempotencyKey,
	})
	if errors.Is(err, broker.ErrInvalidEffectState) {
		// The active effect must settle first; the abort stays recorded.
		return requested, nil
	}
	if err != nil {
		return requested, err
	}
	return finalized, nil
}

var (
	_ TurnAborter    = (*stateappbroker.Store)(nil)
	_ RuntimeStopper = (*Runner)(nil)
)
