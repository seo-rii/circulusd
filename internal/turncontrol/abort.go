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
// ReadTurn is the owner's current turn snapshot for a session. Abort uses it
// to tell a refused transition that the abort has in fact been recorded from
// any other refusal, which the owner's error code alone does not distinguish.
type TurnAborter interface {
	RequestTurnAbort(context.Context, stateappbroker.RequestTurnAbortCommand) (stateappbroker.TurnAbortReceipt, error)
	FinalizeTurnAbort(context.Context, stateappbroker.FinalizeTurnAbortCommand) (stateappbroker.TurnAbortReceipt, error)
	ReadTurn(context.Context, identity.ID) (broker.TurnSnapshot, error)
}

// RuntimeStopper stops a turn's local execution and returns only once it has
// stopped. A turn that is not executing is already stopped. *Runner
// implements it.
type RuntimeStopper interface {
	StopTurn(context.Context, identity.ID) error
}

type AbortRequest struct {
	// SessionID is the Session that owns the turn.
	SessionID identity.ID
	TurnID    identity.ID
	// IdempotencyKey identifies one abort request, such as the public
	// Idempotency-Key. A retry with the same key replays the owner's receipt.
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
//     (SPEC §35.7). Call Abort again once it is.
//
// Every step is idempotent, so Abort may be retried after any failure, with
// the same or with another IdempotencyKey. The owner keeps the first request
// as the audited cause and refuses a request under another key; Abort then
// confirms from the owner's turn snapshot that the abort is recorded and
// carries on with stopping and finalizing. In that case the returned receipt
// describes the owner's current turn rather than the first request's receipt,
// and its Durable field is false. The finalize operation is keyed by the turn,
// so whichever request reaches it first finalizes for all of them.
func Abort(ctx context.Context, aborter TurnAborter, stopper RuntimeStopper, request AbortRequest) (stateappbroker.TurnAbortReceipt, error) {
	if ctx == nil || isNil(aborter) || isNil(stopper) || request.SessionID.Kind() != identity.Session || request.TurnID.Kind() != identity.Turn || request.IdempotencyKey == "" {
		return stateappbroker.TurnAbortReceipt{}, ErrInvalidRequest
	}
	finalize := stateappbroker.FinalizeTurnAbortCommand{TurnID: request.TurnID, OperationKey: "turn-abort-finalize:" + request.TurnID.String()}
	requested, err := aborter.RequestTurnAbort(ctx, stateappbroker.RequestTurnAbortCommand{
		TurnID: request.TurnID, OperationKey: "turn-abort-request:" + request.IdempotencyKey, Reason: request.Reason,
	})
	if errors.Is(err, broker.ErrInvalidEffectState) {
		// Possibly "abort was already requested" under another key. The same
		// sentinel covers every other failed precondition, so ask the owner.
		recorded, pending, found := recordedAbort(ctx, aborter, request)
		switch {
		case found:
			requested, err = recorded, nil
		case !pending:
			// The turn is no longer active. If an earlier request finalized
			// its abort, this replays that receipt; it cannot change a turn.
			if finalized, finalizeErr := aborter.FinalizeTurnAbort(ctx, finalize); finalizeErr == nil {
				requested, err = finalized, nil
			}
		}
	}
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
	finalized, err := aborter.FinalizeTurnAbort(ctx, finalize)
	if errors.Is(err, broker.ErrInvalidEffectState) {
		// Only an unsettled active effect leaves the abort pending. Any other
		// refused finalize is a failure the caller must see.
		if _, pending, found := recordedAbort(ctx, aborter, request); found && pending {
			return requested, nil
		}
	}
	if err != nil {
		return requested, err
	}
	return finalized, nil
}

// recordedAbort reads the owner's current turn. found reports that the turn is
// active with its abort recorded; pending additionally reports an active
// effect that is not settled yet, which is what blocks finalize. When the turn
// is still active without a recorded abort, pending is true and found false,
// so the caller never treats a live turn as finished. A failed read reports
// the same, leaving the caller with the owner's original refusal.
func recordedAbort(ctx context.Context, aborter TurnAborter, request AbortRequest) (receipt stateappbroker.TurnAbortReceipt, pending, found bool) {
	snapshot, err := aborter.ReadTurn(ctx, request.SessionID)
	if err != nil {
		return stateappbroker.TurnAbortReceipt{}, true, false
	}
	if !snapshot.Active || snapshot.TurnID != request.TurnID {
		return stateappbroker.TurnAbortReceipt{}, false, false
	}
	if !snapshot.AbortRequested {
		return stateappbroker.TurnAbortReceipt{}, true, false
	}
	receipt = stateappbroker.TurnAbortReceipt{
		TenantID: snapshot.TenantID, WorkspaceID: snapshot.WorkspaceID, UserID: snapshot.UserID, SessionID: snapshot.SessionID, TurnID: snapshot.TurnID,
		Status: stateappbroker.TurnAbortActive, EventSequence: snapshot.EventSequence,
	}
	effect := snapshot.ActiveEffect
	if effect != nil && effect.State == broker.EffectBlocked {
		receipt.Status = stateappbroker.TurnAbortNeedsConfirmation
	}
	return receipt, effect != nil && effect.State != broker.EffectSettled, true
}

var (
	_ TurnAborter    = (*stateappbroker.Store)(nil)
	_ RuntimeStopper = (*Runner)(nil)
)
