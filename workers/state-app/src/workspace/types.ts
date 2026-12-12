import type { Digest, EffectService, ReplayPolicy } from "@circulusd/protocol-types";

export const WORKSPACE_STATE_SCHEMA_VERSION = 5 as const;
export const WORKSPACE_COMMAND_SCHEMA_VERSION = 3 as const;

/**
 * Hot-state retention for one Workspace cell (review 2026-11-27 B-8).
 *
 * The whole hot state is one host record (`MAX_RECORD_BYTES` / `MAX_RECORD_ITEMS`)
 * that every command decodes, validates and clones several times, so it must not
 * grow with the workspace's lifetime. Records beyond these windows move into the
 * cell's authenticated archive (an index whose anchor is part of the hot state).
 * Nothing is deleted: an archived invocation still answers idempotent replay,
 * ledger lookup and recovery, and an archived lease, ticket or commit ID is still
 * refused on reuse. The windows only bound what is decoded on every command.
 */
export const WORKSPACE_HOT_RETENTION = Object.freeze({
  /**
   * Most revisions kept hot, the current one included; fewer stay hot when
   * they are large (see `revisionItems`). The contiguous window and the
   * separate pinned snapshots together form the GC mark roots (SPEC §16.4).
   * A committed invocation's ledger record leaves with its revision.
   */
  revisions: 16,
  /**
   * Size bound of the hot revisions together with their ledger records, in
   * canonical CBOR items and bytes. A revision stores its whole root closure
   * (twice, with one protection proof per object), so sixteen of them can exceed
   * the host record on their own. The oldest revisions are archived
   * until the rest fits, down to the current revision, and one commit may use at
   * most half of either bound, so the window always holds a revision's parent.
   */
  revisionItems: 48_000,
  revisionBytes: 2 * 1_048_576,
  /**
   * Revisions behind the current one, the current one included, that a live
   * read-only ticket can pin. A read-only ticket is issued only on these, and a
   * mutation revokes older tickets to bound the number of retained roots,
   * even for a reader that repeatedly renews a ticket. Write tickets pin
   * only the base of the active lease, which is the current revision.
   */
  pinnedRevisions: 32,
  /**
   * Live read-only materialization tickets. A further read-only ticket is refused
   * with `RESOURCE_EXHAUSTED` until one expires.
   */
  liveReadOnlyTickets: 32,
  /** Live write materializations of the single active lease. */
  liveWriteTickets: 32,
  /** Combined write tickets and settlement IDs awaiting an archive slot. */
  unarchivedWriteTickets: 64,
  /**
   * Terminal invocations without a commit (released, expired, canceled, timed out,
   * admission expired, or only fail-policy conflict receipts). Active and queued
   * invocations are never archived.
   */
  terminalInvocations: 32,
  /** Reserved lease IDs not referenced by the active lease or the queue. */
  knownLeaseIds: 64,
  /** Reserved materialization ticket IDs not referenced by a live ticket. */
  knownMaterializationTicketIds: 64,
  /**
   * Archive index insertions one command may perform. A command adds at most one
   * revision with its invocation (two insertions), one lease ID and one ticket ID.
   * Existing tickets can expire together, so excess settlement receipts wait for
   * later commands. The host halves this limit on transaction budget overflow.
   */
  archiveMovesPerCommand: 16,
});

/**
 * Waiters one Workspace write queue may hold, canceled and expired ones that
 * have not yet reached the head included. Every waiter carries its admission
 * authority in the hot record, so an unbounded queue would overflow it and
 * stop every command; a further `queue` admission is refused with
 * `RESOURCE_EXHAUSTED` and changes nothing.
 */
export const WORKSPACE_WRITE_QUEUE_LIMIT = 64;

/** Authenticated archive index anchor; same shape as the Session history root. */
export interface WorkspaceArchiveAnchor {
  version: 1;
  root: { nodeId: number; digest: Digest } | null;
  nextNodeId: number;
  size: number;
}

export type WorkspaceArchiveEntry =
  | { readonly kind: "row"; readonly value: unknown }
  | { readonly kind: "marker" }
  | { readonly kind: "released" };

/**
 * One transaction's view of the Workspace archive. Reads verify content digests
 * against the anchor; writes are staged until the host persists the command.
 * `released` marks an invocation that was moved back into hot state.
 */
export interface WorkspaceArchivePort {
  anchor(): WorkspaceArchiveAnchor;
  get(key: string): Promise<WorkspaceArchiveEntry | null>;
  putRow(key: string, value: unknown): Promise<void>;
  putMarker(key: string): Promise<void>;
  release(key: string): Promise<void>;
}

export interface WorkspaceApplyContext {
  /** Server-observed transaction time. */
  readonly transactionTime: number;
  /** Absent in pure use: nothing is archived and an archived lookup fails closed. */
  readonly archive?: WorkspaceArchivePort;
  /** Overrides `WORKSPACE_HOT_RETENTION.archiveMovesPerCommand`. */
  readonly archiveMoveBudget?: number;
}

/** All facts about one invocation moved out of hot state together. */
export interface WorkspaceArchivedInvocation {
  readonly invocationId: string;
  readonly history: WorkspaceLeaseHistoryRecord | null;
  readonly conflicts: readonly WorkspaceLeaseConflictRecord[];
  readonly ledger: WorkspaceInvocationRecord | null;
  /** The committed revision's time when `ledger` is present. */
  readonly committedAt: number | null;
}

export type WorkspaceBackend = "nsjail" | "docker" | "firecracker" | "unkernel" | "gvisor" | "kata";
export type WorkspaceAccessMode = "read_only" | "read_write";
export type WorkspaceLeaseWaitPolicy = "queue" | "fail";
export type WorkspacePermission = "workspace.read" | "workspace.write";
export type WorkspaceAuthorityPurpose = "admission" | "settlement";

/**
 * A fresh, authoritative broker snapshot. Callers supply resource IDs only as
 * comparison targets; the broker adapter must populate this value from the
 * Session authority before invoking the aggregate.
 */
export interface WorkspaceAuthoritySnapshot {
  readonly purpose: WorkspaceAuthorityPurpose;
  readonly serviceBinding: "workspace";
  readonly tenantId: string;
  readonly userId: string;
  readonly sessionId: string;
  readonly workspaceId: string;
  readonly turnId: string;
  readonly runtimeRevision: string;
  readonly policySnapshotDigest: Digest;
  readonly emergencyOverlayDigest: Digest;
  readonly effectivePermissions: readonly WorkspacePermission[];
  readonly sessionStatus: "active" | "closed";
  readonly turnStatus: "active" | "settling" | "aborting" | "completed";
  readonly turnLeaseActive: boolean;
  readonly turnLeaseExpiresAt: number;
  readonly effectStatus: "prepared" | "dispatched" | "externally_committed";
  readonly effectService: EffectService;
  readonly effectOperation: string;
  readonly effectId: string;
  readonly invocationId: string;
  readonly requestDigest: Digest;
  readonly replayPolicy: ReplayPolicy;
  readonly dispatchAttempt: number;
  readonly sandboxId: string;
  readonly backend: WorkspaceBackend;
  readonly turnLeaseGeneration: number;
  readonly placementGeneration: number;
  readonly sandboxGeneration: number;
  readonly authorizationGeneration: number;
  readonly issuedAt: number;
  readonly expiresAt: number;
}

/** A GC-layer proof produced only after tenant-scoped guard CAS succeeds. */
export interface WorkspaceProtectionProof {
  readonly permitId: string;
  readonly tenantId: string;
  readonly objectDigest: Digest;
  readonly guardGeneration: number;
  readonly status: "protected";
}

export interface CreateWorkspaceStateInput {
  readonly workspaceId: string;
  readonly tenantId: string;
  readonly initialRootDigest: Digest;
}

export interface WorkspaceRevision {
  readonly revision: number;
  readonly parentRevision: number | null;
  readonly rootDigest: Digest;
  readonly workspaceCommitId: string | null;
  readonly invocationId: string | null;
  readonly requestDigest: Digest | null;
  readonly referencedObjectDigests: readonly Digest[];
  readonly pendingProtectionPermitIds: readonly string[];
  readonly committedAt: number | null;
}

export interface WorkspaceLeaseRenewalReceipt {
  readonly renewalSequence: number;
  readonly requestedLeaseTtlMs: number;
  readonly expiresAt: number;
}

export interface WorkspaceWriteLease {
  readonly leaseId: string;
  readonly workspaceId: string;
  readonly tenantId: string;
  readonly userId: string;
  readonly invocationId: string;
  readonly requestDigest: Digest;
  readonly effectId: string;
  readonly sessionId: string;
  readonly turnId: string;
  readonly sandboxId: string;
  readonly backend: WorkspaceBackend;
  readonly baseRevision: number;
  readonly leaseGeneration: number;
  readonly dispatchAttempt: number;
  readonly turnLeaseGeneration: number;
  readonly placementGeneration: number;
  readonly sandboxGeneration: number;
  readonly projectionGeneration: number;
  readonly authorizationGeneration: number;
  readonly admissionAuthority: WorkspaceAuthoritySnapshot;
  readonly requestedLeaseTtlMs: number;
  readonly requestedMaximumHoldMs: number;
  readonly acquireDeadline: number;
  readonly waitPolicy: WorkspaceLeaseWaitPolicy;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly maximumHoldDeadline: number;
  readonly renewalSequence: number;
  readonly enqueueSequence: number;
  readonly lastRenewal: WorkspaceLeaseRenewalReceipt | null;
}

export interface WorkspaceLeaseQueueEntry {
  readonly authority: WorkspaceAuthoritySnapshot;
  readonly requestedLeaseId: string;
  readonly sandboxId: string;
  readonly backend: WorkspaceBackend;
  readonly projectionGeneration: number;
  readonly requestedLeaseTtlMs: number;
  readonly requestedMaximumHoldMs: number;
  readonly acquireDeadline: number;
  readonly waitPolicy: WorkspaceLeaseWaitPolicy;
  readonly enqueueSequence: number;
  readonly canceled: boolean;
}

export type WorkspaceLeaseHistoryStatus =
  | "queued"
  | "active"
  | "canceled"
  | "timed_out"
  | "admission_expired"
  | "expired"
  | "released"
  | "committed";

export interface WorkspaceLeaseHistoryRecord {
  readonly invocationId: string;
  readonly requestDigest: Digest;
  readonly effectService: EffectService;
  readonly effectOperation: string;
  readonly effectId: string;
  readonly latestProjectionGeneration: number;
  readonly latestDispatchAttempt: number;
  readonly latestLeaseGeneration: number | null;
  readonly latestEnqueueSequence: number;
  readonly status: WorkspaceLeaseHistoryStatus;
}

export interface WorkspaceWriteLeaseConflictOutcome {
  readonly kind: "write_lease_conflict";
  readonly holderSessionId: string;
  /** Zero means that the FIFO head has not yet acquired a concrete lease generation. */
  readonly leaseGeneration: number;
  readonly expiresAt: number;
}

/** Durable negative receipt for an invocation-bound fail-policy acquisition. */
export interface WorkspaceLeaseConflictRecord {
  readonly invocationId: string;
  readonly requestDigest: Digest;
  readonly dispatchAttempt: number;
  readonly authority: WorkspaceAuthoritySnapshot;
  readonly requestedLeaseId: string;
  readonly sandboxId: string;
  readonly backend: WorkspaceBackend;
  readonly projectionGeneration: number;
  readonly requestedLeaseTtlMs: number;
  readonly requestedMaximumHoldMs: number;
  readonly acquireDeadline: number;
  readonly waitPolicy: "fail";
  readonly recordedAt: number;
  readonly outcome: WorkspaceWriteLeaseConflictOutcome;
}

export interface WorkspaceLeaseFence {
  readonly leaseId: string;
  readonly invocationId: string;
  readonly requestDigest: Digest;
  readonly effectId: string;
  readonly sessionId: string;
  readonly sandboxId: string;
  readonly leaseGeneration: number;
  readonly dispatchAttempt: number;
  readonly turnLeaseGeneration: number;
  readonly placementGeneration: number;
  readonly sandboxGeneration: number;
  readonly projectionGeneration: number;
  readonly authorizationGeneration: number;
}

export interface WorkspaceMaterializationTicket {
  readonly ticketId: string;
  readonly accessMode: WorkspaceAccessMode;
  readonly workspaceId: string;
  readonly tenantId: string;
  readonly userId: string;
  readonly invocationId: string;
  readonly requestDigest: Digest;
  readonly effectId: string;
  readonly sessionId: string;
  readonly turnId: string;
  readonly sandboxId: string;
  readonly backend: WorkspaceBackend;
  readonly revision: number;
  readonly rootDigest: Digest;
  readonly leaseId: string | null;
  readonly leaseGeneration: number | null;
  readonly dispatchAttempt: number;
  readonly turnLeaseGeneration: number;
  readonly placementGeneration: number;
  readonly sandboxGeneration: number;
  readonly projectionGeneration: number;
  readonly authorizationGeneration: number;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly requestedTicketTtlMs: number;
  readonly admissionAuthority: WorkspaceAuthoritySnapshot;
}

export interface WorkspaceCommitResult {
  readonly workspaceCommitId: string;
  readonly revision: number;
  readonly rootDigest: Digest;
}

export interface WorkspaceInvocationRecord {
  readonly invocationId: string;
  readonly requestDigest: Digest;
  readonly baseRevision: number;
  readonly status: "committed";
  readonly result: WorkspaceCommitResult;
  readonly referencedObjectDigests: readonly Digest[];
  readonly pendingProtectionPermitIds: readonly string[];
  readonly protectionProofs: readonly WorkspaceProtectionProof[];
  readonly materializationTicketId: string;
  readonly leaseFence: WorkspaceLeaseFence;
  readonly commitAuthority: WorkspaceAuthoritySnapshot;
}

/** A read-only snapshot outside the contiguous window. Its closure lives in
 * the authenticated invocation archive. Genesis has only its root object. */
export type WorkspacePinnedSnapshot = Pick<WorkspaceRevision, "revision" | "rootDigest" | "invocationId">;

export interface WorkspaceAggregateState {
  schemaVersion: typeof WORKSPACE_STATE_SCHEMA_VERSION;
  workspaceId: string;
  tenantId: string;
  eventSequence: number;
  revision: number;
  rootDigest: Digest;
  /** Hot window: contiguous revisions ending at `revision` (WORKSPACE_HOT_RETENTION). */
  revisions: WorkspaceRevision[];
  /** Distinct older roots retained by read-only tickets, in revision order. */
  pinnedSnapshots: WorkspacePinnedSnapshot[];
  nextLeaseGeneration: number;
  nextLeaseEnqueueSequence: number;
  activeWriteLease: WorkspaceWriteLease | null;
  writeQueue: WorkspaceLeaseQueueEntry[];
  leaseHistory: WorkspaceLeaseHistoryRecord[];
  leaseConflicts: WorkspaceLeaseConflictRecord[];
  materializationTickets: WorkspaceMaterializationTicket[];
  /** Expired write tickets can settle their exact lease but never materialize again. */
  pendingWriteSettlements?: {
    leaseId: string;
    leaseGeneration: number;
    ticketIds: string[];
  };
  knownLeaseIds: string[];
  knownMaterializationTicketIds: string[];
  invocationLedger: WorkspaceInvocationRecord[];
  /** Anchor of the archive holding every record moved out of the hot arrays above. */
  archive: WorkspaceArchiveAnchor;
}

interface WorkspaceCommandBase {
  /** Durable-object transaction fence, not a tenant-selected sequence. */
  readonly expectedEventSequence: number;
  /** Server-observed transaction time injected by the trusted adapter. */
  readonly now: number;
}

export interface AcquireWriteLeaseCommand extends WorkspaceCommandBase {
  readonly kind: "acquire_write_lease";
  readonly authority: WorkspaceAuthoritySnapshot;
  readonly requestedLeaseId: string;
  readonly sandboxId: string;
  readonly backend: WorkspaceBackend;
  readonly projectionGeneration: number;
  readonly requestedLeaseTtlMs: number;
  readonly requestedMaximumHoldMs: number;
  readonly acquireDeadline: number;
  readonly waitPolicy: WorkspaceLeaseWaitPolicy;
}

export interface RenewWriteLeaseCommand extends WorkspaceCommandBase {
  readonly kind: "renew_write_lease";
  readonly leaseFence: WorkspaceLeaseFence;
  readonly nextRenewalSequence: number;
  readonly requestedLeaseTtlMs: number;
  readonly authority: WorkspaceAuthoritySnapshot;
}

export interface ReleaseWriteLeaseCommand extends WorkspaceCommandBase {
  readonly kind: "release_write_lease";
  readonly leaseFence: WorkspaceLeaseFence;
  readonly authority: WorkspaceAuthoritySnapshot;
}

export interface CancelWriteLeaseRequestCommand extends WorkspaceCommandBase {
  readonly kind: "cancel_write_lease_request";
  readonly invocationId: string;
  readonly requestDigest: Digest;
  readonly authority: WorkspaceAuthoritySnapshot;
}

export interface ReconcileWriteQueueCommand extends WorkspaceCommandBase {
  /** Internal alarm/recovery command; broker tenants must not invoke it directly. */
  readonly kind: "reconcile_write_queue";
}

export interface PrepareMaterializationCommand extends WorkspaceCommandBase {
  readonly kind: "prepare_materialization";
  readonly ticketId: string;
  readonly accessMode: WorkspaceAccessMode;
  readonly requestedRevision: number;
  readonly authority: WorkspaceAuthoritySnapshot;
  readonly sandboxId: string;
  readonly backend: WorkspaceBackend;
  readonly projectionGeneration: number;
  readonly leaseFence: WorkspaceLeaseFence | null;
  readonly ticketTtlMs: number;
}

export interface CommitWorkspaceCommand extends WorkspaceCommandBase {
  readonly kind: "commit_workspace";
  readonly materializationTicketId: string;
  readonly leaseFence: WorkspaceLeaseFence;
  readonly baseRevision: number;
  readonly workspaceCommitId: string;
  readonly postExecutionRootDigest: Digest;
  readonly referencedObjectDigests: readonly Digest[];
  readonly protectionProofs: readonly WorkspaceProtectionProof[];
  readonly authority: WorkspaceAuthoritySnapshot;
}

export type WorkspaceCommand =
  | AcquireWriteLeaseCommand
  | RenewWriteLeaseCommand
  | ReleaseWriteLeaseCommand
  | CancelWriteLeaseRequestCommand
  | ReconcileWriteQueueCommand
  | PrepareMaterializationCommand
  | CommitWorkspaceCommand;

export type WorkspaceCommandOutcome =
  | { readonly kind: "write_lease_acquired"; readonly lease: WorkspaceWriteLease }
  | {
      readonly kind: "write_lease_queued";
      readonly invocationId: string;
      readonly enqueueSequence: number;
      readonly queuePosition: number;
    }
  | WorkspaceWriteLeaseConflictOutcome
  | {
      readonly kind: "write_lease_renewed";
      readonly leaseId: string;
      readonly renewalSequence: number;
      readonly expiresAt: number;
    }
  | {
      readonly kind: "write_lease_released";
      readonly leaseId: string;
      readonly promotedInvocationId: string | null;
    }
  | {
      readonly kind: "write_lease_request_canceled";
      readonly invocationId: string;
      readonly enqueueSequence: number;
    }
  | {
      readonly kind: "write_queue_reconciled";
      readonly promotedInvocationId: string | null;
    }
  | {
      readonly kind: "materialization_prepared";
      readonly ticket: WorkspaceMaterializationTicket;
    }
  | { readonly kind: "workspace_committed"; readonly result: WorkspaceCommitResult };

export interface ApplyWorkspaceCommandResult {
  readonly state: WorkspaceAggregateState;
  readonly outcome: WorkspaceCommandOutcome;
  readonly commandDigest: Digest;
  readonly replayed: boolean;
}
