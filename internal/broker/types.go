// Package broker coordinates bounded engine steps and external effect
// boundaries. Durable session state remains owned by the injected DurableStore;
// this package deliberately does not maintain a second turn state machine.
package broker

import (
	"context"
	"errors"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/identity"
)

var (
	ErrInvalidRequest             = errors.New("broker: invalid request")
	ErrAdmissionExpired           = errors.New("broker: new admission authority expired")
	ErrLeaseExpired               = errors.New("broker: turn lease expired")
	ErrStaleGeneration            = errors.New("broker: stale generation")
	ErrFenceMismatch              = errors.New("broker: identity fence mismatch")
	ErrEffectInFlight             = errors.New("broker: effect already in flight")
	ErrInvalidEffectState         = errors.New("broker: invalid effect state")
	ErrIdempotencyConflict        = errors.New("broker: idempotency key reused with different input")
	ErrDurabilityBarrier          = errors.New("broker: durability barrier not confirmed")
	ErrLedgerUnavailable          = errors.New("broker: invocation ledger unavailable")
	ErrLedgerMismatch             = errors.New("broker: invocation ledger proof mismatch")
	ErrDispatchAlreadyStarted     = errors.New("broker: dispatch attempt already started")
	ErrDispatchStartUnknown       = errors.New("broker: dispatch start outcome unknown")
	ErrDispatchStarterUnavailable = errors.New("broker: dispatch starter unavailable")
	// ErrDispatchStartExpired reports a fresh start claim that came back too
	// late for its provider to be started inside the start grace. The claim is
	// consumed and the provider was not called.
	ErrDispatchStartExpired = errors.New("broker: dispatch start claim returned past its start window")
)

type Digest [32]byte

// OpaquePermit preserves the protocol's arbitrary bytes without imposing a
// local token format. String keeps receipts comparable for exact replay checks.
type OpaquePermit string

func (OpaquePermit) String() string { return "opaque-permit<redacted>" }

func (OpaquePermit) GoString() string { return "opaque-permit<redacted>" }

type Generations struct {
	TurnLease     uint64
	Placement     uint64
	Sandbox       uint64
	Authorization uint64
}

// ValidatedTurnFence is a trusted comparison envelope produced after an
// opaque authority validator succeeds. It is not itself a bearer credential;
// DurableStore must still compare it atomically with authoritative state.
type ValidatedTurnFence struct {
	TenantID    identity.ID
	WorkspaceID identity.ID
	SessionID   identity.ID
	TurnID      identity.ID
	Generations Generations
	ExpiresAt   time.Time
}

func (ValidatedTurnFence) String() string { return "validated-turn-authority<redacted>" }

func (ValidatedTurnFence) GoString() string { return "validated-turn-authority<redacted>" }

type EffectService string

const (
	ServiceModel        EffectService = "model"
	ServiceWorkspace    EffectService = "workspace"
	ServiceExecutor     EffectService = "executor"
	ServiceMCP          EffectService = "mcp"
	ServiceArtifact     EffectService = "artifact"
	ServiceExternalTool EffectService = "external-tool"
)

type ReplayPolicy string

const (
	ReplaySafe           ReplayPolicy = "safe"
	ReplayIdempotencyKey ReplayPolicy = "idempotency-key"
	ReplayNever          ReplayPolicy = "never"
	ReplayConfirm        ReplayPolicy = "confirm"
)

type EffectState string

const (
	EffectPrepared            EffectState = "prepared"
	EffectDispatched          EffectState = "dispatched"
	EffectExternallyCommitted EffectState = "externally_committed"
	EffectSettled             EffectState = "settled"
	EffectBlocked             EffectState = "blocked"
)

type EffectSnapshot struct {
	EffectID          identity.ID
	InvocationID      identity.ID
	RequestDigest     Digest
	Service           EffectService
	Operation         string
	ParentOperationID identity.ID
	// ParentOperation preserves a non-op-ID Pi parent identifier; it is empty
	// when ParentOperationID is set. Store adapters validate the original text.
	ParentOperation string
	Ordinal         uint64
	ReplayPolicy    ReplayPolicy
	State           EffectState
	DispatchAttempt uint64
	// Generations follows the current turn until dispatch, then identifies
	// the recorded attempt even when the current turn owner changes.
	Generations       Generations
	ExternalCommitID  identity.ID
	ResultRef         identity.ID
	PreparationPermit *EffectPreparationPermit
	LastDispatch      *DispatchMetadata
	Settlement        *v1.EffectRecord
}

type DispatchMetadata struct {
	DispatchAttempt     uint64
	Generations         Generations
	ProviderRequestID   identity.ID
	ProviderRouteDigest Digest
	Deadline            time.Time
	Start               *DispatchStartPermit
}

type TurnSnapshot struct {
	TenantID             identity.ID
	WorkspaceID          identity.ID
	UserID               identity.ID
	SessionID            identity.ID
	TurnID               identity.ID
	Active               bool
	AbortRequested       bool
	LeaseExpiresAt       time.Time
	Generations          Generations
	CheckpointDigest     Digest
	EventSequence        uint64
	EngineStepLimits     EngineStepBudget
	ActiveEffect         *EffectSnapshot
	Checkpoint           *v1.AgentCheckpoint
	UnconsumedSettlement *v1.EffectRecord
	// ResumeSettlement is the actual canonical-CBOR EngineSettlement. The
	// EffectRecord carries metadata only; an artifact ID cannot replace this body.
	ResumeSettlement []byte
}

type EngineStepBudget struct {
	MaximumEvents         uint64
	MaximumEphemeralBytes uint64
	MaximumWallClock      time.Duration
}

type EngineStepRequest struct {
	Authority    ValidatedTurnFence
	Now          time.Time
	Budget       EngineStepBudget
	OperationKey string
}

type EngineStepPermit struct {
	Opaque                OpaquePermit
	TenantID              identity.ID
	WorkspaceID           identity.ID
	UserID                identity.ID
	OperationKey          string
	SessionID             identity.ID
	TurnID                identity.ID
	Generations           Generations
	ExpectedEventSequence uint64
	CheckpointDigest      Digest
	Budget                EngineStepBudget
	// Deadline can shorten Budget.MaximumWallClock. Execution must enforce it
	// independently; replay preserves the original budget and deadline.
	Deadline             time.Time
	Durable              bool
	Checkpoint           *v1.AgentCheckpoint
	UnconsumedSettlement *v1.EffectRecord
	ResumeSettlement     []byte
}

type BoundaryKind string

const (
	BoundaryCheckpoint    BoundaryKind = "checkpoint"
	BoundaryEffectRequest BoundaryKind = "effect_request"
	BoundaryTurnComplete  BoundaryKind = "turn_complete"
	BoundaryTurnError     BoundaryKind = "turn_error"
)

type EffectIntent struct {
	Service           EffectService
	Operation         string
	ReplayPolicy      ReplayPolicy
	RequestDigest     Digest
	Payload           []byte
	ParentOperationID identity.ID
	// ParentOperation preserves a non-op-ID Pi parent identifier; it is empty
	// when ParentOperationID is set. Store adapters validate the original text.
	ParentOperation string
	Ordinal         uint64
}

type EngineBoundary struct {
	Kind             BoundaryKind
	CheckpointDigest Digest
	Effect           *EffectIntent
	Message          *v1.EngineStepBoundary
}

type EngineStepCommit struct {
	Permit        EngineStepPermit
	Now           time.Time
	OperationKey  string
	RequestDigest Digest
	Boundary      EngineBoundary
}

type EngineStepReceipt struct {
	OperationKey      string
	EventSequence     uint64
	Durable           bool
	PreparedEffect    *v1.EffectRecord
	PreparationPermit *EffectPreparationPermit
}

// EffectPreparationPermit proves a durable effect preparation but cannot by
// itself authorize external I/O.
type EffectPreparationPermit struct {
	EffectKey
	Opaque            OpaquePermit
	TenantID          identity.ID
	WorkspaceID       identity.ID
	UserID            identity.ID
	Service           EffectService
	Operation         string
	ParentOperationID identity.ID
	// ParentOperation preserves a non-op-ID Pi parent identifier; it is empty
	// when ParentOperationID is set. Store adapters validate the original text.
	ParentOperation string
	Ordinal         uint64
	ReplayPolicy    ReplayPolicy
	Generations     Generations
	DispatchAttempt uint64
	Deadline        time.Time
	EventSequence   uint64
	Durable         bool
}

type EffectKey struct {
	SessionID     identity.ID
	TurnID        identity.ID
	EffectID      identity.ID
	InvocationID  identity.ID
	RequestDigest Digest
}

type DispatchRequest struct {
	Authority           ValidatedTurnFence
	Now                 time.Time
	EffectID            identity.ID
	InvocationID        identity.ID
	RequestDigest       Digest
	Service             EffectService
	Operation           string
	OperationKey        string
	OperationDigest     Digest
	PreparationPermit   EffectPreparationPermit
	ProviderRequestID   identity.ID
	ProviderRouteDigest Digest
	Deadline            time.Time
}

type DispatchPermit struct {
	EffectKey
	Opaque            OpaquePermit
	TenantID          identity.ID
	WorkspaceID       identity.ID
	UserID            identity.ID
	Service           EffectService
	Operation         string
	ParentOperationID identity.ID
	// ParentOperation preserves a non-op-ID Pi parent identifier; it is empty
	// when ParentOperationID is set. Store adapters validate the original text.
	ParentOperation     string
	Ordinal             uint64
	ReplayPolicy        ReplayPolicy
	Generations         Generations
	DispatchAttempt     uint64
	ProviderRequestID   identity.ID
	ProviderRouteDigest Digest
	Deadline            time.Time
	EventSequence       uint64
	Durable             bool
}

// DispatchStartRequest consumes one exact durable dispatch attempt before any
// provider I/O. CommandDigest binds the immutable adapter command without
// exposing service-specific payloads to the broker.
type DispatchStartRequest struct {
	Authority     ValidatedTurnFence
	Now           time.Time
	Dispatch      DispatchPermit
	CommandDigest Digest
}

// DispatchStartPermit is a non-expiring single-start claim. Once durable, an
// absent provider result is uncertain and the same dispatch attempt must never
// be started again.
type DispatchStartPermit struct {
	Dispatch      DispatchPermit
	Opaque        OpaquePermit
	CommandDigest Digest
	EventSequence uint64
	Durable       bool
}

func (DispatchStartPermit) String() string { return "dispatch-start-permit<redacted>" }

func (DispatchStartPermit) GoString() string { return "dispatch-start-permit<redacted>" }

type DispatchStartClaim struct {
	Permit DispatchStartPermit
	Fresh  bool
}

var dispatchStartClaimSeal = new(struct{})

// ClaimedDispatchStart is minted only after the broker has verified a fresh,
// durable Session start claim. Its zero value is invalid, and callers outside
// this package cannot construct a value that Open accepts.
type ClaimedDispatchStart struct {
	permit DispatchStartPermit
	seal   *struct{}
}

func (claim ClaimedDispatchStart) Open() (DispatchStartPermit, bool) {
	if claim.seal != dispatchStartClaimSeal {
		return DispatchStartPermit{}, false
	}
	return claim.permit, true
}

func (ClaimedDispatchStart) String() string { return "claimed-dispatch-start<redacted>" }

func (ClaimedDispatchStart) GoString() string { return "claimed-dispatch-start<redacted>" }

type DispatchStartOutcome string

const (
	DispatchStartOutcomeStarted DispatchStartOutcome = "started"
	DispatchStartOutcomeUnknown DispatchStartOutcome = "unknown"
)

type DispatchStartExecution struct {
	Claim   DispatchStartClaim
	Outcome DispatchStartOutcome
}

// DispatchStarter performs exactly one outbound start for one immutable route.
// RouteDigest identifies the adapter revision and provider endpoint/config;
// Start must independently verify both that route and the canonical
// CommandDigest. It must not retry the provider operation internally; every
// returned error is classified unknown.
type DispatchStarter interface {
	RouteDigest() Digest
	Start(context.Context, ClaimedDispatchStart) error
}

type SettlementRequest struct {
	Authority        ValidatedTurnFence
	Now              time.Time
	EffectID         identity.ID
	InvocationID     identity.ID
	RequestDigest    Digest
	DispatchAttempt  uint64
	ExternalCommitID identity.ID
	ResultRef        identity.ID
	Error            *v1.PublicError
	OperationKey     string
	SettlementDigest Digest
}

type SettlementReceipt struct {
	EffectKey
	TenantID         identity.ID
	WorkspaceID      identity.ID
	State            EffectState
	DispatchAttempt  uint64
	ExternalCommitID identity.ID
	ResultRef        identity.ID
	Error            *v1.PublicError
	OperationDigest  Digest
	RecoveryKind     RecoverySettlementKind
	Effect           *v1.EffectRecord
	EventSequence    uint64
	Durable          bool
}

type ConfirmationRequest struct {
	Authority         ValidatedTurnFence
	Now               time.Time
	EffectID          identity.ID
	InvocationID      identity.ID
	RequestDigest     Digest
	Service           EffectService
	Operation         string
	DispatchAttempt   uint64
	ProviderRequestID identity.ID
	OperationKey      string
	OperationDigest   Digest
}

type ConfirmationReceipt struct {
	EffectKey
	TenantID          identity.ID
	WorkspaceID       identity.ID
	Service           EffectService
	Operation         string
	DispatchAttempt   uint64
	ProviderRequestID identity.ID
	ExternalCommitID  identity.ID
	ResultRef         identity.ID
	OperationDigest   Digest
	EventSequence     uint64
	Durable           bool
}

type LedgerStatus string

const (
	LedgerAbsent    LedgerStatus = "absent"
	LedgerInflight  LedgerStatus = "inflight"
	LedgerCommitted LedgerStatus = "committed"
	LedgerFailed    LedgerStatus = "failed"
	LedgerUnknown   LedgerStatus = "unknown"
)

type LedgerRecord struct {
	Status              LedgerStatus
	TenantID            identity.ID
	WorkspaceID         identity.ID
	EffectID            identity.ID
	InvocationID        identity.ID
	RequestDigest       Digest
	Service             EffectService
	Operation           string
	DispatchAttempt     uint64
	ProviderRequestID   identity.ID
	ProviderRouteDigest Digest
	ExternalCommitID    identity.ID
	ResultRef           identity.ID
}

type LedgerLookup struct {
	EffectKey
	TenantID            identity.ID
	WorkspaceID         identity.ID
	Service             EffectService
	Operation           string
	DispatchAttempt     uint64
	ProviderRequestID   identity.ID
	ProviderRouteDigest Digest
}

type InvocationLedger interface {
	Lookup(context.Context, LedgerLookup) (LedgerRecord, error)
}

type RecoveryAction string

const (
	RecoveryNone              RecoveryAction = "none"
	RecoveryDispatch          RecoveryAction = "dispatch"
	RecoveryReplay            RecoveryAction = "replay_same_invocation"
	RecoveryWaitExternal      RecoveryAction = "wait_external"
	RecoverySettleOnly        RecoveryAction = "settle_only"
	RecoverySettleFailed      RecoveryAction = "settle_failed"
	RecoverySettleInterrupted RecoveryAction = "settle_interrupted_unknown"
	RecoveryNeedsConfirmation RecoveryAction = "needs_confirmation"
	RecoveryAwaitConfirmation RecoveryAction = "await_confirmation"
)

type RecoveryRequest struct {
	Authority           ValidatedTurnFence
	Now                 time.Time
	EffectID            identity.ID
	InvocationID        identity.ID
	RequestDigest       Digest
	OperationKey        string
	OperationDigest     Digest
	UserConfirmed       bool
	ProviderRequestID   identity.ID
	ProviderRouteDigest Digest
	Deadline            time.Time
	Reason              *v1.PublicError
}

// RecoveryDecision is the outcome of one recovery operation. DispatchAttempt
// is the attempt the decision is about; for RecoveryReplay that is the newly
// reserved attempt carried by DispatchPermit, on the first response and on
// every replay of the operation. PreparationPermit accompanies
// RecoveryDispatch. With RecoveryReplay only the call that reserved the retry
// returns it: the dispatch consumed it, and a replay returns DispatchPermit
// alone.
type RecoveryDecision struct {
	Action            RecoveryAction
	EffectKey         EffectKey
	ReplayPolicy      ReplayPolicy
	DispatchAttempt   uint64
	ExternalCommitID  identity.ID
	ResultRef         identity.ID
	PreparationPermit *EffectPreparationPermit
	DispatchPermit    *DispatchPermit
	SettlementReceipt *SettlementReceipt
	BlockReceipt      *BlockReceipt
	// NotBefore is set with RecoveryWaitExternal when the wait is for a
	// claimed attempt's start grace: the permit deadline plus
	// DispatchStartGrace. Before it no recovery operation can close the
	// attempt. From it on, a recovery under a new operation key decides by
	// replay policy; the operation that returned this decision keeps
	// replaying the wait, because its key is bound to the receipts it already
	// produced. It is zero when the wait has no such bound, for example an
	// in-progress ledger record of a turn that was not aborted.
	NotBefore time.Time
}

// DurableStore is the authoritative Session-state adapter. Every mutation is
// atomic, compares the supplied snapshot/fences, provides idempotency, and
// returns only after its durability barrier completes. Durable=false is a
// fail-closed signal used by adapters that cannot prove that contract. A start
// claim compares the exact originally persisted DispatchPermit proof and is
// mutually exclusive with retry preparation, uncertain blocking, and
// interrupted recovery settlement for that attempt.
type DurableStore interface {
	LookupOperation(context.Context, OperationLookup) (OperationReceipt, error)
	// ReadTurn exposes a retry permit only while the reservation remains
	// current. Queueing or cancelling another turn does not supersede it.
	ReadTurn(context.Context, identity.ID) (TurnSnapshot, error)
	// A live grant may follow queue-only progress. Reacquiring it updates
	// only ExpectedEventSequence and preserves its opaque proof and deadline.
	AcquireEngineStep(context.Context, AcquireStepCommand) (EngineStepPermit, error)
	// CommitEngineStep checks for an exact retained operation (including the
	// request digest, permit proof, and boundary) before applying snapshot and
	// deadline checks. Without that receipt, stale snapshots must never mutate.
	CommitEngineStep(context.Context, CommitStepCommand) (EngineStepReceipt, error)
	// For retries, compare the original source snapshot and atomically check
	// that the same reservation survived only queue changes since issuance.
	MarkDispatched(context.Context, MarkDispatchedCommand) (DispatchPermit, error)
	ClaimDispatchStart(context.Context, ClaimDispatchStartCommand) (DispatchStartClaim, error)
	MarkExternallyCommitted(context.Context, MarkExternalCommand) (ConfirmationReceipt, error)
	SettleEffect(context.Context, SettleCommand) (SettlementReceipt, error)
	BlockEffect(context.Context, BlockCommand) (BlockReceipt, error)
	PrepareRetry(context.Context, PrepareRetryCommand) (EffectPreparationPermit, error)
	SettleRecovery(context.Context, SettleRecoveryCommand) (SettlementReceipt, error)
}

type OperationKind string

const (
	OperationDispatch           OperationKind = "dispatch"
	OperationConfirmation       OperationKind = "confirmation"
	OperationSettlement         OperationKind = "settlement"
	OperationRecoverySettlement OperationKind = "recovery_settlement"
	OperationBlock              OperationKind = "block"
)

type OperationLookup struct {
	Kind            OperationKind
	OperationKey    string
	OperationDigest Digest
	TenantID        identity.ID
	WorkspaceID     identity.ID
	SessionID       identity.ID
}

type OperationReceipt struct {
	Found           bool
	Kind            OperationKind
	OperationDigest Digest
	Dispatch        *DispatchPermit
	Confirmation    *ConfirmationReceipt
	Settlement      *SettlementReceipt
	Block           *BlockReceipt
}

type AcquireStepCommand struct {
	Snapshot     TurnSnapshot
	Now          time.Time
	Budget       EngineStepBudget
	OperationKey string
	// AbsoluteDeadline bounds the immutable budget by current admission and
	// lease expiry. It must be after Now and no later than Now + MaximumWallClock.
	AbsoluteDeadline time.Time
}

type CommitStepCommand struct {
	Snapshot      TurnSnapshot
	Permit        EngineStepPermit
	Now           time.Time
	OperationKey  string
	RequestDigest Digest
	Boundary      EngineBoundary
}

type MarkDispatchedCommand struct {
	Snapshot            TurnSnapshot
	Key                 EffectKey
	Service             EffectService
	Operation           string
	OperationKey        string
	OperationDigest     Digest
	PreparationPermit   EffectPreparationPermit
	ProviderRequestID   identity.ID
	ProviderRouteDigest Digest
	Now                 time.Time
	Deadline            time.Time
}

// ClaimDispatchStartCommand must atomically compare Snapshot and the exact
// originally persisted Dispatch proof with current authoritative state, reject
// a concurrent retry preparation, and persist the exact command digest before
// returning Fresh=true. Exact replays return the original permit with
// Fresh=false. PrepareRetry, BlockEffect, and interrupted SettleRecovery must
// atomically reject an already persisted start claim in the same transaction
// domain.
type ClaimDispatchStartCommand struct {
	Snapshot      TurnSnapshot
	Dispatch      DispatchPermit
	CommandDigest Digest
	Now           time.Time
}

type MarkExternalCommand struct {
	Snapshot        TurnSnapshot
	Key             EffectKey
	Record          LedgerRecord
	DispatchAttempt uint64
	OperationKey    string
	OperationDigest Digest
}

type SettleCommand struct {
	Snapshot         TurnSnapshot
	Key              EffectKey
	ExternalCommitID identity.ID
	ResultRef        identity.ID
	Error            *v1.PublicError
	DispatchAttempt  uint64
	OperationKey     string
	SettlementDigest Digest
}

type BlockCommand struct {
	Snapshot        TurnSnapshot
	Key             EffectKey
	OperationKey    string
	OperationDigest Digest
	Reason          *v1.PublicError
}

type BlockReceipt struct {
	EffectKey
	TenantID        identity.ID
	WorkspaceID     identity.ID
	State           EffectState
	ReplayPolicy    ReplayPolicy
	DispatchAttempt uint64
	OperationDigest Digest
	Reason          *v1.PublicError
	EventSequence   uint64
	Durable         bool
}

// PrepareRetryCommand reserves a replay of a dispatched effect, or renews an
// initial preparation after expiry or invalidation by a generation change.
// Initial renewal requires a live turn, current snapshot/fences, no abort and
// no prior dispatch. It retains effect/invocation identity and attempt 1.
// The owner may cap the requested Deadline by its trusted preparation TTL.
// It persists a new opaque proof and receipt atomically and rejects replacement
// of a live preparation.
// Exact operation replays return the original receipt, including after expiry;
// each subsequent renewal therefore needs a distinct operation key.
type PrepareRetryCommand struct {
	Snapshot        TurnSnapshot
	Key             EffectKey
	OperationKey    string
	OperationDigest Digest
	Now             time.Time
	Deadline        time.Time
	UserConfirmed   bool
}

type RecoverySettlementKind string

const (
	RecoverySettlementFailed      RecoverySettlementKind = "failed"
	RecoverySettlementInterrupted RecoverySettlementKind = "interrupted_unknown"
)

type SettleRecoveryCommand struct {
	Snapshot        TurnSnapshot
	Key             EffectKey
	OperationKey    string
	OperationDigest Digest
	Kind            RecoverySettlementKind
	Error           *v1.PublicError
}
