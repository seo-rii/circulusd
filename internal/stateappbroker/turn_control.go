package stateappbroker

import (
	"context"
	"time"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/identity"
)

// Turn control is bound to the turn rather than to an event-sequence snapshot,
// so it does not race with the lease holder's own effect transitions. These
// operations are not part of broker.DurableStore: the coordinator does not yet
// renew leases or relay aborts, so their call sites are left to their callers.

// RenewTurnLeaseCommand asks the state owner to extend the current lease. Only
// the exact current fence may renew; the owner computes the new expiry from its
// trusted clock and policy (min(now + TTL, activation + maxTurnWallClock)).
type RenewTurnLeaseCommand struct {
	TurnID       identity.ID
	Generations  broker.Generations
	OperationKey string
	Now          time.Time
}

// TurnLeaseRenewal is the original, replayable receipt of one renewal. The
// renewal keeps the fence and event sequence; generation rotation is separate.
type TurnLeaseRenewal struct {
	TenantID, WorkspaceID, UserID, SessionID, TurnID identity.ID
	Generations                                      broker.Generations
	LeaseExpiresAt                                   time.Time
	WallClockDeadline                                time.Time
	EventSequence                                    uint64
	Durable                                          bool
}

// RequestTurnAbortCommand records an abort for the active turn, or cancels a
// queued turn. The first reason is kept; a later request with another
// operation key is refused.
type RequestTurnAbortCommand struct {
	TurnID       identity.ID
	OperationKey string
	Reason       string
}

// FinalizeTurnAbortCommand makes an abort-requested active turn terminal once
// its active effect, if any, is settled.
type FinalizeTurnAbortCommand struct {
	TurnID       identity.ID
	OperationKey string
}

type TurnAbortStatus string

const (
	// The abort is recorded; the active effect must settle before finalize.
	TurnAbortActive            TurnAbortStatus = "active"
	TurnAbortNeedsConfirmation TurnAbortStatus = "needs_confirmation"
	// The turn is terminal.
	TurnAbortAborted TurnAbortStatus = "aborted"
	// The queued turn is cancelled and is skipped when it reaches the head.
	TurnAbortQueued TurnAbortStatus = "queued"
)

type TurnAbortReceipt struct {
	TenantID, WorkspaceID, UserID, SessionID, TurnID identity.ID
	Status                                           TurnAbortStatus
	EventSequence                                    uint64
	Durable                                          bool
}

func (store *Store) RenewTurnLease(ctx context.Context, command RenewTurnLeaseCommand) (TurnLeaseRenewal, error) {
	if store == nil || command.TurnID.Kind() != identity.Turn || command.Generations.Authorization != store.scope.ExpectedAuthorizationGeneration || !validOperationKey(command.OperationKey) {
		return TurnLeaseRenewal{}, broker.ErrInvalidRequest
	}
	now, err := millis(command.Now)
	if err != nil {
		return TurnLeaseRenewal{}, err
	}
	value, err := store.call(ctx, "renew-lease", canonical.Map{"turnId": command.TurnID.String(), "fence": fenceValue(command.Generations), "operationKey": command.OperationKey, "nowUnixMs": now})
	if err != nil {
		return TurnLeaseRenewal{}, err
	}
	d := decoder{store: store}
	m := d.record(value, "tenantId", "workspaceId", "userId", "sessionId", "turnId", "fence", "leaseExpiresAt", "wallClockDeadline", "eventSequence", "durable")
	tenant, workspace, user, session, turn := d.scope(m)
	renewal := TurnLeaseRenewal{TenantID: tenant, WorkspaceID: workspace, UserID: user, SessionID: session, TurnID: turn, Generations: d.fence(m["fence"]),
		LeaseExpiresAt: d.time(m["leaseExpiresAt"]), WallClockDeadline: d.time(m["wallClockDeadline"]), EventSequence: d.uint(m["eventSequence"]), Durable: d.durable(m["durable"])}
	// A replayed receipt may predate this request's clock, but never another
	// turn, another fence, or a lease past its own wall-clock bound.
	if turn != command.TurnID || renewal.Generations != command.Generations || renewal.EventSequence == 0 || renewal.LeaseExpiresAt.After(renewal.WallClockDeadline) {
		d.fail()
	}
	return renewal, d.err
}

func (store *Store) RequestTurnAbort(ctx context.Context, command RequestTurnAbortCommand) (TurnAbortReceipt, error) {
	var check decoder
	if check.identifier(command.Reason); store == nil || check.err != nil || command.TurnID.Kind() != identity.Turn || !validOperationKey(command.OperationKey) {
		return TurnAbortReceipt{}, broker.ErrInvalidRequest
	}
	value, err := store.call(ctx, "request-abort", canonical.Map{"turnId": command.TurnID.String(), "operationKey": command.OperationKey, "abortReason": command.Reason})
	if err != nil {
		return TurnAbortReceipt{}, err
	}
	return store.decodeAbort(value, command.TurnID, TurnAbortActive, TurnAbortNeedsConfirmation, TurnAbortAborted, TurnAbortQueued)
}

func (store *Store) FinalizeTurnAbort(ctx context.Context, command FinalizeTurnAbortCommand) (TurnAbortReceipt, error) {
	if store == nil || command.TurnID.Kind() != identity.Turn || !validOperationKey(command.OperationKey) {
		return TurnAbortReceipt{}, broker.ErrInvalidRequest
	}
	value, err := store.call(ctx, "finalize-abort", canonical.Map{"turnId": command.TurnID.String(), "operationKey": command.OperationKey})
	if err != nil {
		return TurnAbortReceipt{}, err
	}
	return store.decodeAbort(value, command.TurnID, TurnAbortAborted)
}

func (store *Store) decodeAbort(value canonical.Value, turnID identity.ID, allowed ...TurnAbortStatus) (TurnAbortReceipt, error) {
	d := decoder{store: store}
	m := d.record(value, "tenantId", "workspaceId", "userId", "sessionId", "turnId", "status", "eventSequence", "durable")
	tenant, workspace, user, session, turn := d.scope(m)
	receipt := TurnAbortReceipt{TenantID: tenant, WorkspaceID: workspace, UserID: user, SessionID: session, TurnID: turn,
		Status: TurnAbortStatus(d.text(m["status"])), EventSequence: d.uint(m["eventSequence"]), Durable: d.durable(m["durable"])}
	known := false
	for _, status := range allowed {
		known = known || receipt.Status == status
	}
	if !known || turn != turnID || receipt.EventSequence == 0 {
		d.fail()
	}
	return receipt, d.err
}

func validOperationKey(key string) bool {
	var d decoder
	d.identifier(key)
	return d.err == nil
}
