package broker

import (
	"context"
	"fmt"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/identity"
)

// EffectReconcileRequest carries the subordinate terminal observation needed
// to finish, or exactly replay, Session settlement after recovery. Recovery
// remains the sole source of the authoritative effect decision.
type EffectReconcileRequest struct {
	Recovery RecoveryRequest

	DispatchAttempt        uint64
	ExternalCommitID       identity.ID
	ResultRef              identity.ID
	TerminalError          *v1.PublicError
	SettlementOperationKey string
	SettlementDigest       Digest
}

// EffectReconciler joins an existing recovery decision to its settlement-only
// Session transition. It owns no provider and never calls one. The recovery
// it runs is not read-only: RecoverEffect may durably prepare and mark a retry
// dispatch, block an uncertain effect, or settle an interrupted or failed
// effect before the reconciler sees the decision.
type EffectReconciler struct {
	coordinator *Coordinator
}

func NewEffectReconciler(coordinator *Coordinator) (*EffectReconciler, error) {
	if coordinator == nil {
		return nil, fmt.Errorf("%w: coordinator is required", ErrInvalidRequest)
	}
	return &EffectReconciler{coordinator: coordinator}, nil
}

// Reconcile asks the Coordinator for one recovery decision. A settle-only
// decision must exactly match the subordinate terminal observation before it
// can be settled. RecoveryNone is allowed through SettleEffect only to recover
// the original durable receipt for an exact replay. Every other decision is
// returned unchanged, including any permit or receipt RecoverEffect already
// persisted; a returned DispatchPermit is the caller's to start.
func (reconciler *EffectReconciler) Reconcile(ctx context.Context, request EffectReconcileRequest) (RecoveryDecision, error) {
	if ctx == nil {
		return RecoveryDecision{}, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return RecoveryDecision{}, err
	}
	if reconciler == nil || reconciler.coordinator == nil ||
		request.DispatchAttempt == 0 ||
		request.ExternalCommitID.Kind() != identity.Commit ||
		request.ResultRef != (identity.ID{}) && request.ResultRef.Kind() != identity.Artifact ||
		(request.ResultRef == (identity.ID{})) == (request.TerminalError == nil) ||
		request.SettlementOperationKey == "" || request.SettlementDigest == (Digest{}) {
		return RecoveryDecision{}, ErrInvalidRequest
	}

	settlement := SettlementRequest{
		Authority:        request.Recovery.Authority,
		Now:              request.Recovery.Now,
		EffectID:         request.Recovery.EffectID,
		InvocationID:     request.Recovery.InvocationID,
		RequestDigest:    request.Recovery.RequestDigest,
		DispatchAttempt:  request.DispatchAttempt,
		ExternalCommitID: request.ExternalCommitID,
		ResultRef:        request.ResultRef,
		Error:            request.TerminalError,
		OperationKey:     request.SettlementOperationKey,
		SettlementDigest: request.SettlementDigest,
	}
	// An exact replay of a settled reconciliation is answered from the
	// settlement receipt before recovery reads the turn: once the engine has
	// consumed the settlement there is no active effect left to recover, and
	// the turn may have ended. SettleEffect validates the replayed receipt.
	replay, err := reconciler.coordinator.store.LookupOperation(ctx, OperationLookup{
		Kind: OperationSettlement, OperationKey: request.SettlementOperationKey, OperationDigest: request.SettlementDigest,
		TenantID: request.Recovery.Authority.TenantID, WorkspaceID: request.Recovery.Authority.WorkspaceID, SessionID: request.Recovery.Authority.SessionID,
	})
	if err != nil {
		return RecoveryDecision{}, fmt.Errorf("lookup reconciled settlement receipt: %w", err)
	}
	if replay.Found {
		receipt, err := reconciler.coordinator.SettleEffect(ctx, settlement)
		if err != nil {
			return RecoveryDecision{}, fmt.Errorf("replay reconciled settlement: %w", err)
		}
		return RecoveryDecision{
			Action: RecoveryNone, EffectKey: receipt.EffectKey, ReplayPolicy: replayPolicyOf(receipt.Effect),
			DispatchAttempt: receipt.DispatchAttempt, SettlementReceipt: &receipt,
		}, nil
	}

	decision, err := reconciler.coordinator.RecoverEffect(ctx, request.Recovery)
	if err != nil {
		return RecoveryDecision{}, err
	}
	switch decision.Action {
	case RecoverySettleOnly:
		if decision.DispatchAttempt != request.DispatchAttempt ||
			decision.ExternalCommitID != request.ExternalCommitID ||
			decision.ResultRef != request.ResultRef {
			return RecoveryDecision{}, fmt.Errorf("%w: terminal observation differs from recovery decision", ErrLedgerMismatch)
		}
	case RecoveryNone:
		// SettleEffect's operation lookup returns the original durable receipt.
		// A missing or conflicting settlement remains fail-closed.
	case RecoverySettleFailed:
		return decision, nil
	default:
		return decision, nil
	}

	receipt, err := reconciler.coordinator.SettleEffect(ctx, settlement)
	if err != nil {
		return RecoveryDecision{}, fmt.Errorf("settle recovered effect: %w", err)
	}
	decision.SettlementReceipt = &receipt
	return decision, nil
}

func replayPolicyOf(effect *v1.EffectRecord) ReplayPolicy {
	switch effect.GetReplayPolicy() {
	case v1.ReplayPolicy_REPLAY_POLICY_SAFE:
		return ReplaySafe
	case v1.ReplayPolicy_REPLAY_POLICY_IDEMPOTENCY_KEY:
		return ReplayIdempotencyKey
	case v1.ReplayPolicy_REPLAY_POLICY_NEVER:
		return ReplayNever
	case v1.ReplayPolicy_REPLAY_POLICY_CONFIRM:
		return ReplayConfirm
	default:
		return ""
	}
}
