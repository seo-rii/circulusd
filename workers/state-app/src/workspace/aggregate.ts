import {
  ProtocolValidationError,
  digestStructuredValue,
  normalizeProtocolValue,
  parseDigest,
  type Digest,
  type EffectService,
} from "@circulusd/protocol-types";

import { workspaceError } from "./errors.ts";
import {
  WORKSPACE_COMMAND_SCHEMA_VERSION,
  WORKSPACE_HOT_RETENTION,
  WORKSPACE_STATE_SCHEMA_VERSION,
  WORKSPACE_WRITE_QUEUE_LIMIT,
  type AcquireWriteLeaseCommand,
  type ApplyWorkspaceCommandResult,
  type CreateWorkspaceStateInput,
  type WorkspaceAggregateState,
  type WorkspaceApplyContext,
  type WorkspaceArchiveAnchor,
  type WorkspaceArchivedInvocation,
  type WorkspaceArchivePort,
  type WorkspaceAuthoritySnapshot,
  type WorkspaceBackend,
  type WorkspaceCommand,
  type WorkspaceCommandOutcome,
  type WorkspaceInvocationRecord,
  type WorkspaceLeaseConflictRecord,
  type WorkspaceLeaseFence,
  type WorkspaceLeaseHistoryRecord,
  type WorkspaceLeaseHistoryStatus,
  type WorkspaceLeaseQueueEntry,
  type WorkspaceMaterializationTicket,
  type WorkspacePermission,
  type WorkspacePinnedSnapshot,
  type WorkspaceProtectionProof,
  type WorkspaceRevision,
  type WorkspaceWriteLeaseConflictOutcome,
  type WorkspaceWriteLease,
} from "./types.ts";

const textEncoder = new TextEncoder();

function compareUtf8(left: string, right: string): number {
  const leftBytes = textEncoder.encode(left);
  const rightBytes = textEncoder.encode(right);
  const sharedLength = Math.min(leftBytes.byteLength, rightBytes.byteLength);
  for (let index = 0; index < sharedLength; index += 1) {
    const difference = (leftBytes[index] ?? 0) - (rightBytes[index] ?? 0);
    if (difference !== 0) {
      return difference;
    }
  }
  return leftBytes.byteLength - rightBytes.byteLength;
}

const WORKSPACE_AUTHORITY_FIELDS = [
  "purpose",
  "serviceBinding",
  "tenantId",
  "userId",
  "sessionId",
  "workspaceId",
  "turnId",
  "runtimeRevision",
  "policySnapshotDigest",
  "emergencyOverlayDigest",
  "effectivePermissions",
  "sessionStatus",
  "turnStatus",
  "turnLeaseActive",
  "turnLeaseExpiresAt",
  "effectStatus",
  "effectService",
  "effectOperation",
  "effectId",
  "invocationId",
  "requestDigest",
  "replayPolicy",
  "dispatchAttempt",
  "sandboxId",
  "backend",
  "turnLeaseGeneration",
  "placementGeneration",
  "sandboxGeneration",
  "authorizationGeneration",
  "issuedAt",
  "expiresAt",
] as const;

function validatedDataRecord(value: unknown, field: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    workspaceError("INVALID_ARGUMENT", `${field} must be an object`);
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    workspaceError("INVALID_ARGUMENT", `${field} must be a plain object`);
  }
  const record = value as Record<string, unknown>;
  for (const key of Reflect.ownKeys(record)) {
    const descriptor = Object.getOwnPropertyDescriptor(record, key);
    if (
      typeof key !== "string" ||
      descriptor === undefined ||
      !descriptor.enumerable ||
      !("value" in descriptor)
    ) {
      workspaceError(
        "INVALID_ARGUMENT",
        `${field}.${String(key)} must be an enumerable data property`,
      );
    }
  }
  return record;
}

function validatedExactKeys(
  value: unknown,
  fields: readonly string[],
  field: string,
): Record<string, unknown> {
  const record = validatedDataRecord(value, field);
  for (const key of Reflect.ownKeys(record)) {
    if (typeof key !== "string" || !fields.includes(key)) {
      workspaceError("INVALID_ARGUMENT", `${field} has unknown field ${String(key)}`);
    }
  }
  for (const key of fields) {
    if (!Object.prototype.hasOwnProperty.call(record, key)) {
      workspaceError("INVALID_ARGUMENT", `${field} is missing field ${key}`);
    }
  }
  return record;
}

function validatedIdentifier(value: unknown, field: string): string {
  let normalized;
  try {
    normalized = normalizeProtocolValue(value);
  } catch (error) {
    if (error instanceof ProtocolValidationError) {
      workspaceError("INVALID_ARGUMENT", `${field}: ${error.message}`);
    }
    throw error;
  }
  if (typeof normalized !== "string" || normalized.length === 0) {
    workspaceError("INVALID_ARGUMENT", `${field} must be a non-empty string`);
  }
  if (normalized !== value) {
    workspaceError("INVALID_ARGUMENT", `${field} must be NFC-normalized`);
  }
  if (textEncoder.encode(normalized).byteLength > 256 || /\p{Cc}/u.test(normalized)) {
    workspaceError("INVALID_ARGUMENT", `${field} is not a valid protocol identifier`);
  }
  return normalized;
}

function validatedInteger(value: unknown, field: string, minimum: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum) {
    workspaceError(
      "INVALID_ARGUMENT",
      `${field} must be a safe integer greater than or equal to ${minimum}`,
    );
  }
  return value;
}

function checkedAdd(left: number, right: number, field: string): number {
  const result = left + right;
  if (!Number.isSafeInteger(result)) {
    workspaceError("INVALID_ARGUMENT", `${field} exceeds the safe integer range`);
  }
  return result;
}

function validatedBackend(value: unknown, field: string): WorkspaceBackend {
  if (value !== "nsjail" && value !== "docker" && value !== "firecracker" && value !== "unkernel" && value !== "gvisor" && value !== "kata") {
    workspaceError("INVALID_ARGUMENT", `${field} must be nsjail, docker, firecracker, unkernel, gvisor, or kata`);
  }
  return value;
}

function validatedEffectService(value: unknown, field: string): EffectService {
  if (
    value !== "model" &&
    value !== "workspace" &&
    value !== "executor" &&
    value !== "mcp" &&
    value !== "artifact" &&
    value !== "external-tool"
  ) {
    workspaceError("INVALID_ARGUMENT", `${field} is invalid`);
  }
  return value;
}

function validatedAuthority(
  value: unknown,
  state: WorkspaceAggregateState,
  field: string,
  now: number | null,
  requiredPermission: WorkspacePermission | null,
  requiredPurpose: "admission" | "settlement" | null,
): WorkspaceAuthoritySnapshot {
  const record = validatedExactKeys(value, WORKSPACE_AUTHORITY_FIELDS, field);
  if (record.purpose !== "admission" && record.purpose !== "settlement") {
    workspaceError("INVALID_ARGUMENT", `${field}.purpose is invalid`);
  }
  if (requiredPurpose !== null && record.purpose !== requiredPurpose) {
    workspaceError("PERMISSION_DENIED", `${field}.purpose cannot authorize this operation`);
  }
  if (record.serviceBinding !== "workspace") {
    workspaceError("PERMISSION_DENIED", `${field}.serviceBinding must be workspace`);
  }
  validatedIdentifier(record.tenantId, `${field}.tenantId`);
  validatedIdentifier(record.userId, `${field}.userId`);
  validatedIdentifier(record.sessionId, `${field}.sessionId`);
  validatedIdentifier(record.workspaceId, `${field}.workspaceId`);
  validatedIdentifier(record.turnId, `${field}.turnId`);
  validatedIdentifier(record.runtimeRevision, `${field}.runtimeRevision`);
  parseDigest(record.policySnapshotDigest, `${field}.policySnapshotDigest`);
  parseDigest(record.emergencyOverlayDigest, `${field}.emergencyOverlayDigest`);
  if (!Array.isArray(record.effectivePermissions)) {
    workspaceError("INVALID_ARGUMENT", `${field}.effectivePermissions must be an array`);
  }
  let previousPermission = "";
  for (const permission of record.effectivePermissions) {
    if (permission !== "workspace.read" && permission !== "workspace.write") {
      workspaceError("INVALID_ARGUMENT", `${field}.effectivePermissions contains an invalid value`);
    }
    if (permission <= previousPermission) {
      workspaceError(
        "INVALID_ARGUMENT",
        `${field}.effectivePermissions must be a unique sorted set`,
      );
    }
    previousPermission = permission;
  }
  if (
    requiredPermission !== null &&
    !record.effectivePermissions.includes(requiredPermission)
  ) {
    workspaceError("PERMISSION_DENIED", `${requiredPermission} permission is required`);
  }
  if (record.sessionStatus !== "active" && record.sessionStatus !== "closed") {
    workspaceError("INVALID_ARGUMENT", `${field}.sessionStatus is invalid`);
  }
  if (
    record.turnStatus !== "active" &&
    record.turnStatus !== "settling" &&
    record.turnStatus !== "aborting" &&
    record.turnStatus !== "completed"
  ) {
    workspaceError("INVALID_ARGUMENT", `${field}.turnStatus is invalid`);
  }
  if (typeof record.turnLeaseActive !== "boolean") {
    workspaceError("INVALID_ARGUMENT", `${field}.turnLeaseActive must be boolean`);
  }
  const turnLeaseExpiresAt = validatedInteger(
    record.turnLeaseExpiresAt,
    `${field}.turnLeaseExpiresAt`,
    1,
  );
  if (
    record.effectStatus !== "prepared" &&
    record.effectStatus !== "dispatched" &&
    record.effectStatus !== "externally_committed"
  ) {
    workspaceError("INVALID_ARGUMENT", `${field}.effectStatus is invalid`);
  }
  validatedEffectService(record.effectService, `${field}.effectService`);
  validatedIdentifier(record.effectOperation, `${field}.effectOperation`);
  validatedIdentifier(record.effectId, `${field}.effectId`);
  validatedIdentifier(record.invocationId, `${field}.invocationId`);
  parseDigest(record.requestDigest, `${field}.requestDigest`);
  if (
    record.replayPolicy !== "safe" &&
    record.replayPolicy !== "idempotency-key" &&
    record.replayPolicy !== "never" &&
    record.replayPolicy !== "confirm"
  ) {
    workspaceError("INVALID_ARGUMENT", `${field}.replayPolicy is invalid`);
  }
  validatedInteger(record.dispatchAttempt, `${field}.dispatchAttempt`, 1);
  validatedIdentifier(record.sandboxId, `${field}.sandboxId`);
  validatedBackend(record.backend, `${field}.backend`);
  validatedInteger(record.turnLeaseGeneration, `${field}.turnLeaseGeneration`, 0);
  validatedInteger(record.placementGeneration, `${field}.placementGeneration`, 0);
  validatedInteger(record.sandboxGeneration, `${field}.sandboxGeneration`, 0);
  validatedInteger(record.authorizationGeneration, `${field}.authorizationGeneration`, 0);
  const issuedAt = validatedInteger(record.issuedAt, `${field}.issuedAt`, 0);
  const expiresAt = validatedInteger(record.expiresAt, `${field}.expiresAt`, 1);
  if (issuedAt >= expiresAt) {
    workspaceError("INVALID_ARGUMENT", `${field} time bounds are invalid`);
  }
  if (record.tenantId !== state.tenantId || record.workspaceId !== state.workspaceId) {
    workspaceError("PERMISSION_DENIED", `${field} scope does not match the workspace`);
  }
  if (now !== null) {
    if (
      record.sessionStatus !== "active" ||
      record.turnStatus === "completed" ||
      record.turnLeaseActive !== true ||
      now >= turnLeaseExpiresAt
    ) {
      workspaceError("FAILED_PRECONDITION", `${field} is not backed by an active turn lease`);
    }
    if (now < issuedAt) {
      workspaceError("FAILED_PRECONDITION", `${field} was issued in the future`);
    }
    if (
      record.purpose === "admission" &&
      (record.turnStatus !== "active" ||
        record.effectStatus === "externally_committed" ||
        now >= expiresAt)
    ) {
      workspaceError("FAILED_PRECONDITION", `${field} cannot admit a new operation`);
    }
    if (
      record.purpose === "settlement" &&
      record.effectStatus !== "dispatched" &&
      record.effectStatus !== "externally_committed"
    ) {
      workspaceError("FAILED_PRECONDITION", `${field} effect is not settleable`);
    }
  }
  return structuredClone(record) as unknown as WorkspaceAuthoritySnapshot;
}

function authorityIdentityMatches(
  left: WorkspaceAuthoritySnapshot,
  right: WorkspaceAuthoritySnapshot,
): boolean {
  return (
    left.tenantId === right.tenantId &&
    left.userId === right.userId &&
    left.sessionId === right.sessionId &&
    left.workspaceId === right.workspaceId &&
    left.turnId === right.turnId &&
    left.runtimeRevision === right.runtimeRevision &&
    left.policySnapshotDigest === right.policySnapshotDigest &&
    left.emergencyOverlayDigest === right.emergencyOverlayDigest &&
    left.effectivePermissions.length === right.effectivePermissions.length &&
    left.effectivePermissions.every(
      (permission, index) => permission === right.effectivePermissions[index],
    ) &&
    left.effectService === right.effectService &&
    left.effectOperation === right.effectOperation &&
    left.effectId === right.effectId &&
    left.invocationId === right.invocationId &&
    left.requestDigest === right.requestDigest &&
    left.replayPolicy === right.replayPolicy &&
    left.dispatchAttempt === right.dispatchAttempt &&
    left.sandboxId === right.sandboxId &&
    left.backend === right.backend &&
    left.turnLeaseGeneration === right.turnLeaseGeneration &&
    left.placementGeneration === right.placementGeneration &&
    left.sandboxGeneration === right.sandboxGeneration &&
    left.authorizationGeneration === right.authorizationGeneration
  );
}

function stableSettlementIdentityMatches(
  current: WorkspaceAuthoritySnapshot,
  historical: WorkspaceAuthoritySnapshot,
): boolean {
  return (
    current.tenantId === historical.tenantId &&
    current.userId === historical.userId &&
    current.sessionId === historical.sessionId &&
    current.workspaceId === historical.workspaceId &&
    current.turnId === historical.turnId &&
    current.runtimeRevision === historical.runtimeRevision &&
    current.policySnapshotDigest === historical.policySnapshotDigest &&
    current.effectService === historical.effectService &&
    current.effectOperation === historical.effectOperation &&
    current.effectId === historical.effectId &&
    current.invocationId === historical.invocationId &&
    current.requestDigest === historical.requestDigest &&
    current.replayPolicy === historical.replayPolicy &&
    current.dispatchAttempt === historical.dispatchAttempt &&
    current.sandboxId === historical.sandboxId &&
    current.backend === historical.backend
  );
}

function authorizationRotationIsMonotonicAndNonWidening(
  current: WorkspaceAuthoritySnapshot,
  historical: WorkspaceAuthoritySnapshot,
): boolean {
  if (current.authorizationGeneration < historical.authorizationGeneration) {
    return false;
  }
  if (current.authorizationGeneration === historical.authorizationGeneration) {
    return (
      current.emergencyOverlayDigest === historical.emergencyOverlayDigest &&
      current.effectivePermissions.length === historical.effectivePermissions.length &&
      current.effectivePermissions.every(
        (permission, index) => permission === historical.effectivePermissions[index],
      )
    );
  }
  return current.effectivePermissions.every((permission) =>
    historical.effectivePermissions.includes(permission),
  );
}

function authorityCanRefreshQueuedAdmission(
  current: WorkspaceAuthoritySnapshot,
  historical: WorkspaceAuthoritySnapshot,
): boolean {
  return (
    stableSettlementIdentityMatches(current, historical) &&
    current.turnLeaseGeneration === historical.turnLeaseGeneration &&
    current.placementGeneration === historical.placementGeneration &&
    current.sandboxGeneration === historical.sandboxGeneration &&
    authorizationRotationIsMonotonicAndNonWidening(current, historical)
  );
}

function authorityCanSettleLease(
  authority: WorkspaceAuthoritySnapshot,
  lease: WorkspaceWriteLease,
): boolean {
  return (
    stableSettlementIdentityMatches(authority, lease.admissionAuthority) &&
    authority.tenantId === lease.tenantId &&
    authority.userId === lease.userId &&
    authority.sessionId === lease.sessionId &&
    authority.turnId === lease.turnId &&
    authority.effectId === lease.effectId &&
    authority.invocationId === lease.invocationId &&
    authority.requestDigest === lease.requestDigest &&
    authority.dispatchAttempt === lease.dispatchAttempt &&
    authority.sandboxId === lease.sandboxId &&
    authority.backend === lease.backend &&
    authority.turnLeaseGeneration === lease.turnLeaseGeneration &&
    authority.placementGeneration === lease.placementGeneration &&
    authority.sandboxGeneration === lease.sandboxGeneration &&
    authorizationRotationIsMonotonicAndNonWidening(authority, lease.admissionAuthority)
  );
}

function authorityMatchesLease(
  authority: WorkspaceAuthoritySnapshot,
  lease: WorkspaceWriteLease,
): boolean {
  return (
    authorityIdentityMatches(authority, lease.admissionAuthority) &&
    authority.tenantId === lease.tenantId &&
    authority.userId === lease.userId &&
    authority.sessionId === lease.sessionId &&
    authority.turnId === lease.turnId &&
    authority.effectId === lease.effectId &&
    authority.invocationId === lease.invocationId &&
    authority.requestDigest === lease.requestDigest &&
    authority.dispatchAttempt === lease.dispatchAttempt &&
    authority.sandboxId === lease.sandboxId &&
    authority.backend === lease.backend &&
    authority.turnLeaseGeneration === lease.turnLeaseGeneration &&
    authority.placementGeneration === lease.placementGeneration &&
    authority.sandboxGeneration === lease.sandboxGeneration &&
    authority.authorizationGeneration === lease.authorizationGeneration
  );
}

function acquireMatchesLease(
  command: AcquireWriteLeaseCommand,
  authority: WorkspaceAuthoritySnapshot,
  lease: WorkspaceWriteLease,
): boolean {
  return (
    authorityMatchesLease(authority, lease) &&
    authorityIdentityMatches(authority, lease.admissionAuthority) &&
    command.requestedLeaseId === lease.leaseId &&
    command.sandboxId === lease.sandboxId &&
    command.backend === lease.backend &&
    command.projectionGeneration === lease.projectionGeneration &&
    command.requestedLeaseTtlMs === lease.requestedLeaseTtlMs &&
    command.requestedMaximumHoldMs === lease.requestedMaximumHoldMs &&
    command.acquireDeadline === lease.acquireDeadline &&
    command.waitPolicy === lease.waitPolicy
  );
}

function acquireMatchesQueue(
  command: AcquireWriteLeaseCommand,
  authority: WorkspaceAuthoritySnapshot,
  queued: WorkspaceLeaseQueueEntry,
): boolean {
  const existing = queued.authority;
  return (
    authorityCanRefreshQueuedAdmission(authority, existing) &&
    queued.requestedLeaseId === command.requestedLeaseId &&
    queued.sandboxId === command.sandboxId &&
    queued.backend === command.backend &&
    queued.projectionGeneration === command.projectionGeneration &&
    queued.requestedLeaseTtlMs === command.requestedLeaseTtlMs &&
    queued.requestedMaximumHoldMs === command.requestedMaximumHoldMs &&
    queued.acquireDeadline === command.acquireDeadline &&
    queued.waitPolicy === command.waitPolicy
  );
}

function acquireMatchesConflict(
  command: AcquireWriteLeaseCommand,
  authority: WorkspaceAuthoritySnapshot,
  conflict: WorkspaceLeaseConflictRecord,
): boolean {
  return (
    stableSettlementIdentityMatches(authority, conflict.authority) &&
    command.requestedLeaseId === conflict.requestedLeaseId &&
    command.sandboxId === conflict.sandboxId &&
    command.backend === conflict.backend &&
    command.projectionGeneration === conflict.projectionGeneration &&
    command.requestedLeaseTtlMs === conflict.requestedLeaseTtlMs &&
    command.requestedMaximumHoldMs === conflict.requestedMaximumHoldMs &&
    command.acquireDeadline === conflict.acquireDeadline &&
    command.waitPolicy === conflict.waitPolicy
  );
}

function latestDispatchAttemptForInvocation(
  state: WorkspaceAggregateState,
  invocationId: string,
): number | null {
  const historyAttempt = state.leaseHistory.find(
    (record) => record.invocationId === invocationId,
  )?.latestDispatchAttempt;
  let latest = historyAttempt ?? null;
  for (const conflict of state.leaseConflicts) {
    if (
      conflict.invocationId === invocationId &&
      (latest === null || conflict.dispatchAttempt > latest)
    ) {
      latest = conflict.dispatchAttempt;
    }
  }
  return latest;
}

function validatedAcquireInputs(
  command: AcquireWriteLeaseCommand,
  state: WorkspaceAggregateState,
  now: number,
): WorkspaceAuthoritySnapshot {
  const authority = validatedAuthority(
    command.authority,
    state,
    "authority",
    now,
    "workspace.write",
    "admission",
  );
  validatedIdentifier(command.requestedLeaseId, "requestedLeaseId");
  validatedIdentifier(command.sandboxId, "sandboxId");
  validatedBackend(command.backend, "backend");
  if (authority.sandboxId !== command.sandboxId || authority.backend !== command.backend) {
    workspaceError("PERMISSION_DENIED", "authority sandbox scope does not match the request");
  }
  validatedInteger(command.projectionGeneration, "projectionGeneration", 0);
  const ttl = validatedInteger(command.requestedLeaseTtlMs, "requestedLeaseTtlMs", 1);
  const maximumHold = validatedInteger(
    command.requestedMaximumHoldMs,
    "requestedMaximumHoldMs",
    1,
  );
  if (maximumHold < ttl) {
    workspaceError(
      "INVALID_ARGUMENT",
      "requestedMaximumHoldMs must be greater than or equal to requestedLeaseTtlMs",
    );
  }
  validatedInteger(command.acquireDeadline, "acquireDeadline", 1);
  if (command.waitPolicy !== "queue" && command.waitPolicy !== "fail") {
    workspaceError("INVALID_ARGUMENT", "waitPolicy must be queue or fail");
  }
  checkedAdd(now, ttl, "initial lease expiry");
  checkedAdd(now, maximumHold, "maximum hold deadline");
  return authority;
}

function validatedFence(fence: WorkspaceLeaseFence, field = "leaseFence"): void {
  const record = validatedExactKeys(
    fence,
    [
      "leaseId",
      "invocationId",
      "requestDigest",
      "effectId",
      "sessionId",
      "sandboxId",
      "leaseGeneration",
      "dispatchAttempt",
      "turnLeaseGeneration",
      "placementGeneration",
      "sandboxGeneration",
      "projectionGeneration",
      "authorizationGeneration",
    ],
    field,
  );
  validatedIdentifier(record.leaseId, `${field}.leaseId`);
  validatedIdentifier(record.invocationId, `${field}.invocationId`);
  parseDigest(record.requestDigest, `${field}.requestDigest`);
  validatedIdentifier(record.effectId, `${field}.effectId`);
  validatedIdentifier(record.sessionId, `${field}.sessionId`);
  validatedIdentifier(record.sandboxId, `${field}.sandboxId`);
  validatedInteger(record.leaseGeneration, `${field}.leaseGeneration`, 1);
  validatedInteger(record.dispatchAttempt, `${field}.dispatchAttempt`, 1);
  validatedInteger(record.turnLeaseGeneration, `${field}.turnLeaseGeneration`, 0);
  validatedInteger(record.placementGeneration, `${field}.placementGeneration`, 0);
  validatedInteger(record.sandboxGeneration, `${field}.sandboxGeneration`, 0);
  validatedInteger(record.projectionGeneration, `${field}.projectionGeneration`, 0);
  validatedInteger(record.authorizationGeneration, `${field}.authorizationGeneration`, 0);
}

function currentLeaseForFence(
  state: WorkspaceAggregateState,
  fence: WorkspaceLeaseFence,
): WorkspaceWriteLease {
  validatedFence(fence);
  const lease = state.activeWriteLease;
  if (lease === null) {
    workspaceError("NOT_FOUND", "there is no active workspace write lease");
  }
  if (
    lease.invocationId === fence.invocationId &&
    lease.requestDigest !== fence.requestDigest
  ) {
    workspaceError(
      "IDEMPOTENCY_CONFLICT",
      `invocationId ${fence.invocationId} was reused with a different request digest`,
    );
  }
  if (
    lease.invocationId !== fence.invocationId ||
    lease.requestDigest !== fence.requestDigest ||
    lease.effectId !== fence.effectId ||
    lease.sessionId !== fence.sessionId
  ) {
    workspaceError("NOT_FOUND", "the lease fence does not identify the active invocation");
  }
  if (
    !fencesEqual(
      {
        leaseId: lease.leaseId,
        invocationId: lease.invocationId,
        requestDigest: lease.requestDigest,
        effectId: lease.effectId,
        sessionId: lease.sessionId,
        sandboxId: lease.sandboxId,
        leaseGeneration: lease.leaseGeneration,
        dispatchAttempt: lease.dispatchAttempt,
        turnLeaseGeneration: lease.turnLeaseGeneration,
        placementGeneration: lease.placementGeneration,
        sandboxGeneration: lease.sandboxGeneration,
        projectionGeneration: lease.projectionGeneration,
        authorizationGeneration: lease.authorizationGeneration,
      },
      fence,
    )
  ) {
    workspaceError("STALE_GENERATION", "the workspace lease fence is stale");
  }
  return lease;
}

function leaseHistoryIndex(
  state: WorkspaceAggregateState,
  invocationId: string,
): number {
  return state.leaseHistory.findIndex((record) => record.invocationId === invocationId);
}

function setLeaseHistory(
  state: WorkspaceAggregateState,
  record: WorkspaceLeaseHistoryRecord,
): void {
  const index = leaseHistoryIndex(state, record.invocationId);
  if (index === -1) {
    state.leaseHistory.push(record);
  } else {
    state.leaseHistory[index] = record;
  }
}

function dropWriteTicketsForLease(state: WorkspaceAggregateState, leaseId: string): void {
  delete state.pendingWriteSettlements;
  state.materializationTickets = state.materializationTickets.filter(
    (ticket) => ticket.accessMode === "read_only" || ticket.leaseId !== leaseId,
  );
}

// ---------------------------------------------------------------------------
// Hot-state retention (review 2026-11-27 B-8). Records leave hot state only by
// moving into the authenticated archive; see WORKSPACE_HOT_RETENTION.
// ---------------------------------------------------------------------------

const archiveKey = {
  invocation: (invocationId: string) => `invocation\u0000${invocationId}`,
  leaseId: (leaseId: string) => `lease-id\u0000${leaseId}`,
  ticketId: (ticketId: string) => `ticket-id\u0000${ticketId}`,
  commitId: (workspaceCommitId: string) => `commit-id\u0000${workspaceCommitId}`,
} as const;

/** One command's archive access and remaining insertion budget. */
interface ArchiveSession {
  readonly port: WorkspaceArchivePort | undefined;
  remaining: number;
}

function emptyArchiveAnchor(): WorkspaceArchiveAnchor {
  return { version: 1, root: null, nextNodeId: 1, size: 0 };
}

function validatedArchiveAnchor(value: unknown): WorkspaceArchiveAnchor {
  const record = validatedExactKeys(value, ["version", "root", "nextNodeId", "size"], "state.archive");
  if (record.version !== 1) {
    workspaceError("FAILED_PRECONDITION", "unsupported workspace archive anchor version");
  }
  const nextNodeId = validatedInteger(record.nextNodeId, "state.archive.nextNodeId", 1);
  const size = validatedInteger(record.size, "state.archive.size", 0);
  if (record.root === null) {
    if (size !== 0 || nextNodeId !== 1) {
      workspaceError("FAILED_PRECONDITION", "empty workspace archive anchor is inconsistent");
    }
  } else {
    const root = validatedExactKeys(record.root, ["nodeId", "digest"], "state.archive.root");
    const nodeId = validatedInteger(root.nodeId, "state.archive.root.nodeId", 1);
    parseDigest(root.digest, "state.archive.root.digest");
    if (size === 0 || nodeId >= nextNodeId) {
      workspaceError("FAILED_PRECONDITION", "workspace archive anchor is inconsistent");
    }
  }
  return record as unknown as WorkspaceArchiveAnchor;
}

function archiveAnchorsEqual(
  left: WorkspaceArchiveAnchor,
  right: WorkspaceArchiveAnchor,
): boolean {
  return (
    left.version === right.version &&
    left.nextNodeId === right.nextNodeId &&
    left.size === right.size &&
    (left.root === null
      ? right.root === null
      : right.root !== null &&
        left.root.nodeId === right.root.nodeId &&
        left.root.digest === right.root.digest)
  );
}

function hotRevision(
  state: WorkspaceAggregateState,
  revision: number,
): WorkspaceRevision | undefined {
  const first = state.revisions[0]?.revision;
  if (first === undefined || revision < first) {
    return undefined;
  }
  return state.revisions[revision - first];
}

function availableArchive(
  state: WorkspaceAggregateState,
  port: WorkspaceArchivePort | undefined,
): WorkspaceArchivePort | null {
  if (port !== undefined) {
    return port;
  }
  if (state.archive.size > 0) {
    // Absence from hot state proves nothing once records were archived.
    workspaceError(
      "FAILED_PRECONDITION",
      "archived Workspace records cannot be checked without the cell archive",
    );
  }
  return null;
}

async function archivedReservation(
  state: WorkspaceAggregateState,
  port: WorkspaceArchivePort | undefined,
  key: string,
): Promise<boolean> {
  const archive = availableArchive(state, port);
  if (archive === null) {
    return false;
  }
  const entry = await archive.get(key);
  if (entry === null) {
    return false;
  }
  if (entry.kind !== "marker") {
    workspaceError("FAILED_PRECONDITION", "archived ID reservation is malformed");
  }
  return true;
}

// Older ticket reservations and read-only tickets have a bare marker. Only
// an authenticated write receipt for the current lease permits settlement.
async function archivedTicket(
  state: WorkspaceAggregateState,
  port: WorkspaceArchivePort | undefined,
  ticketId: string,
): Promise<"reserved" | "settleable" | null> {
  const entry = await availableArchive(state, port)?.get(archiveKey.ticketId(ticketId));
  if (entry === undefined || entry === null) return null;
  if (entry.kind === "marker") return "reserved";
  if (entry.kind !== "row") workspaceError("FAILED_PRECONDITION", "invalid archived ticket reservation");
  const row = validatedExactKeys(entry.value, ["ticketId", "leaseId", "leaseGeneration"], "archived write ticket");
  if (row.ticketId !== ticketId) workspaceError("FAILED_PRECONDITION", "archived ticket ID mismatch");
  const leaseId = validatedIdentifier(row.leaseId, "archived write lease ID");
  const generation = validatedInteger(row.leaseGeneration, "archived write lease generation", 1);
  const lease = state.activeWriteLease;
  return lease !== null && lease.leaseId === leaseId && lease.leaseGeneration === generation ? "settleable" : "reserved";
}

function invocationIsHot(state: WorkspaceAggregateState, invocationId: string): boolean {
  return (
    state.leaseHistory.some((record) => record.invocationId === invocationId) ||
    state.leaseConflicts.some((record) => record.invocationId === invocationId) ||
    state.invocationLedger.some((record) => record.invocationId === invocationId)
  );
}

function validatedArchivedInvocation(
  value: unknown,
  state: WorkspaceAggregateState,
  invocationId: string,
): WorkspaceArchivedInvocation {
  const record = validatedExactKeys(
    value,
    ["invocationId", "history", "conflicts", "ledger", "committedAt"],
    "archived invocation",
  );
  const fail = (message: string): never => workspaceError("FAILED_PRECONDITION", message);
  if (record.invocationId !== invocationId) {
    fail("archived invocation is filed under another invocation ID");
  }
  const history = record.history as WorkspaceLeaseHistoryRecord | null;
  if (history !== null) {
    validateLeaseHistoryRecord(history);
    if (
      history.invocationId !== invocationId ||
      history.status === "active" ||
      history.status === "queued"
    ) {
      fail("archived lease history is inconsistent");
    }
  }
  if (!Array.isArray(record.conflicts)) {
    fail("archived lease conflicts must be an array");
  }
  const conflicts = record.conflicts as WorkspaceLeaseConflictRecord[];
  const attempts = new Set<number>();
  for (const conflict of conflicts) {
    const validated = validateLeaseConflictRecord(conflict, state);
    if (
      validated.invocationId !== invocationId ||
      attempts.has(validated.dispatchAttempt) ||
      validated.requestDigest !== (history?.requestDigest ?? conflicts[0]?.requestDigest)
    ) {
      fail("archived lease conflict receipt is inconsistent");
    }
    attempts.add(validated.dispatchAttempt);
  }
  const ledger = record.ledger as WorkspaceInvocationRecord | null;
  if (ledger === null) {
    if (record.committedAt !== null || history?.status === "committed") {
      fail("archived invocation lacks its committed ledger record");
    }
    if (history === null && conflicts.length === 0) {
      fail("archived invocation is empty");
    }
  } else {
    const { resultRevision } = validateInvocationLedgerRecord(ledger, state);
    validatedInteger(record.committedAt, "archived invocation committedAt", 0);
    if (
      ledger.invocationId !== invocationId ||
      history === null ||
      history.status !== "committed" ||
      history.requestDigest !== ledger.requestDigest ||
      resultRevision >= (state.revisions[0]?.revision ?? 0)
    ) {
      fail("archived invocation ledger record is inconsistent");
    }
  }
  return record as unknown as WorkspaceArchivedInvocation;
}

/** The archived facts about an invocation that is not hot, or null. */
async function archivedInvocation(
  state: WorkspaceAggregateState,
  port: WorkspaceArchivePort | undefined,
  invocationId: string,
): Promise<WorkspaceArchivedInvocation | null> {
  if (invocationIsHot(state, invocationId)) {
    return null;
  }
  const archive = availableArchive(state, port);
  if (archive === null) {
    return null;
  }
  const entry = await archive.get(archiveKey.invocation(invocationId));
  if (entry === null) {
    return null;
  }
  if (entry.kind !== "row") {
    workspaceError("FAILED_PRECONDITION", "a released archived invocation is missing from hot state");
  }
  return validatedArchivedInvocation(entry.value, state, invocationId);
}

async function pinnedClosure(
  state: WorkspaceAggregateState,
  port: WorkspaceArchivePort | undefined,
  pin: WorkspacePinnedSnapshot,
): Promise<readonly Digest[]> {
  if (pin.invocationId === null) return [pin.rootDigest];
  const committed = (await archivedInvocation(state, port, pin.invocationId))?.ledger;
  if (
    !committed ||
    committed.result.revision !== pin.revision ||
    committed.result.rootDigest !== pin.rootDigest
  ) {
    workspaceError("FAILED_PRECONDITION", "pinned snapshot lacks its archived commit");
  }
  return committed.referencedObjectDigests;
}

/**
 * Collect the tenant's complete retained object set for this Workspace at
 * one archive anchor. A missing or inconsistent pin must abort the mark
 * pass, so no caller can sweep with a partially collected set.
 */
export async function retainedWorkspaceObjectDigests(
  state: WorkspaceAggregateState,
  archive: WorkspaceArchivePort,
): Promise<ReadonlySet<Digest>> {
  assertWorkspaceInvariants(state);
  if (!archiveAnchorsEqual(archive.anchor(), state.archive)) {
    workspaceError("FAILED_PRECONDITION", "the Workspace archive does not match the state anchor");
  }
  const objects = new Set(state.revisions.flatMap((revision) => revision.referencedObjectDigests));
  for (const pin of state.pinnedSnapshots) {
    for (const digest of await pinnedClosure(state, archive, pin)) objects.add(digest);
  }
  return objects;
}

/** A new reader can share a detached snapshot only while another ticket still holds it. */
async function retainedReadSnapshot(
  state: WorkspaceAggregateState,
  port: WorkspaceArchivePort | undefined,
  revision: number,
  now: number,
): Promise<WorkspacePinnedSnapshot | undefined> {
  const hot = hotRevision(state, revision);
  if (hot !== undefined) return hot;
  const pin = state.pinnedSnapshots.find((entry) => entry.revision === revision);
  if (!pin || !state.materializationTickets.some((ticket) =>
    ticket.accessMode === "read_only" && ticket.revision === revision && now < ticket.expiresAt)) {
    return undefined;
  }
  await pinnedClosure(state, port, pin);
  return pin;
}

/**
 * Reads the archived facts about an invocation that is no longer hot. Pass the
 * result to `lookupWorkspaceInvocation` or `projectWorkspaceInvocationForRecovery`.
 */
export async function readArchivedWorkspaceInvocation(
  state: WorkspaceAggregateState,
  archive: WorkspaceArchivePort,
  invocationIdInput: string,
): Promise<WorkspaceArchivedInvocation | null> {
  assertWorkspaceInvariants(state);
  if (!archiveAnchorsEqual(archive.anchor(), state.archive)) {
    workspaceError("FAILED_PRECONDITION", "the Workspace archive does not match the state anchor");
  }
  const invocationId = validatedIdentifier(invocationIdInput, "invocationId");
  return archivedInvocation(state, archive, invocationId);
}

/**
 * Resolves a caller-supplied archived lookup result for an invocation absent
 * from hot state. `undefined` means the caller did not consult the archive, which
 * proves nothing once the cell has archived records.
 */
export function resolvedArchivedInvocation(
  state: WorkspaceAggregateState,
  invocationId: string,
  archived: WorkspaceArchivedInvocation | null | undefined,
): WorkspaceArchivedInvocation | null {
  if (invocationIsHot(state, invocationId)) {
    return null;
  }
  if (archived === undefined) {
    availableArchive(state, undefined);
    return null;
  }
  return archived === null ? null : validatedArchivedInvocation(archived, state, invocationId);
}

/** Moves a non-committed archived invocation back into hot state for a new attempt. */
async function rehydrateInvocation(
  state: WorkspaceAggregateState,
  session: ArchiveSession,
  archived: WorkspaceArchivedInvocation,
): Promise<void> {
  if (session.port === undefined || archived.ledger !== null) {
    workspaceError("FAILED_PRECONDITION", "only an uncommitted archived invocation can resume");
  }
  if (archived.history !== null) {
    state.leaseHistory.push(structuredClone(archived.history));
  }
  state.leaseConflicts.push(...structuredClone(archived.conflicts));
  await session.port.release(archiveKey.invocation(archived.invocationId));
  session.remaining = Math.max(0, session.remaining - 1);
}

function takeInvocation(
  state: WorkspaceAggregateState,
  invocationId: string,
  committedAt: number | null,
): WorkspaceArchivedInvocation {
  const history = state.leaseHistory.find((record) => record.invocationId === invocationId);
  const ledger = state.invocationLedger.find((record) => record.invocationId === invocationId);
  const archived: WorkspaceArchivedInvocation = {
    invocationId,
    history: history ?? null,
    conflicts: state.leaseConflicts.filter((record) => record.invocationId === invocationId),
    ledger: ledger ?? null,
    committedAt: ledger === undefined ? null : committedAt,
  };
  state.leaseHistory = state.leaseHistory.filter((record) => record.invocationId !== invocationId);
  state.leaseConflicts = state.leaseConflicts.filter(
    (record) => record.invocationId !== invocationId,
  );
  state.invocationLedger = state.invocationLedger.filter(
    (record) => record.invocationId !== invocationId,
  );
  return archived;
}

async function archiveReservedIds(
  ids: readonly string[],
  referenced: ReadonlySet<string>,
  window: number,
  key: (id: string) => string,
  session: ArchiveSession,
  port: WorkspaceArchivePort,
): Promise<string[]> {
  let unreferenced = ids.filter((id) => !referenced.has(id)).length;
  const kept: string[] = [];
  for (const id of ids) {
    if (unreferenced > window && session.remaining > 0 && !referenced.has(id)) {
      await port.putMarker(key(id));
      session.remaining -= 1;
      unreferenced -= 1;
    } else {
      kept.push(id);
    }
  }
  return kept;
}

function writeTicketMatchesLease(ticket: WorkspaceMaterializationTicket, lease: WorkspaceWriteLease): boolean {
  return ticket.leaseId === lease.leaseId && ticket.leaseGeneration === lease.leaseGeneration &&
    ticket.invocationId === lease.invocationId && ticket.requestDigest === lease.requestDigest &&
    ticket.effectId === lease.effectId && ticket.sessionId === lease.sessionId &&
    ticket.sandboxId === lease.sandboxId && ticket.backend === lease.backend &&
    ticket.dispatchAttempt === lease.dispatchAttempt && ticket.turnLeaseGeneration === lease.turnLeaseGeneration &&
    ticket.placementGeneration === lease.placementGeneration && ticket.sandboxGeneration === lease.sandboxGeneration &&
    ticket.projectionGeneration === lease.projectionGeneration && ticket.authorizationGeneration === lease.authorizationGeneration;
}

/** Expiry ends materialization. An already running writer may still settle the
 * exact lease, so replace its full ticket with a lease-bound ID reservation. */
async function pruneExpiredTickets(state: WorkspaceAggregateState, now: number, session: ArchiveSession): Promise<void> {
  const lease = state.activeWriteLease;
  if (lease === null || now >= lease.expiresAt) {
    delete state.pendingWriteSettlements;
    state.materializationTickets = state.materializationTickets.filter((ticket) => now < ticket.expiresAt);
    return;
  }

  const pending = state.pendingWriteSettlements?.ticketIds ?? [];
  state.materializationTickets = state.materializationTickets.filter((ticket) => {
    if (now < ticket.expiresAt) return true;
    if (ticket.accessMode === "read_write" && ticket.revision === lease.baseRevision && writeTicketMatchesLease(ticket, lease)) {
      // Only pre-limit states can exceed this backlog. Drain those in batches
      // without dropping a settlement proof or admitting more write tickets.
      if (pending.length >= WORKSPACE_HOT_RETENTION.unarchivedWriteTickets) return true;
      pending.push(ticket.ticketId);
    }
    return false;
  });
  const { leaseId, leaseGeneration } = lease;
  if (session.port !== undefined && pending.length > 0) {
    const moved = new Set(pending.splice(0, session.remaining));
    for (const ticketId of moved) {
      await session.port.putRow(archiveKey.ticketId(ticketId), { ticketId, leaseId, leaseGeneration });
      session.remaining -= 1;
    }
    state.knownMaterializationTicketIds = state.knownMaterializationTicketIds.filter((id) => !moved.has(id));
  }
  if (pending.length > 0) state.pendingWriteSettlements = { leaseId, leaseGeneration, ticketIds: pending };
  else delete state.pendingWriteSettlements;
}

interface EncodedWeight {
  items: number;
  bytes: number;
}

function cborHeadBytes(argument: number): number {
  if (argument < 24) return 1;
  if (argument <= 0xff) return 2;
  if (argument <= 0xffff) return 3;
  return argument <= 0xffff_ffff ? 5 : 9;
}

/** Adds the canonical CBOR items and bytes of a validated state value. */
function addEncodedWeight(value: unknown, weight: EncodedWeight): void {
  weight.items += 1;
  if (typeof value === "string") {
    const length = textEncoder.encode(value).byteLength;
    weight.bytes += cborHeadBytes(length) + length;
  } else if (typeof value === "number") {
    weight.bytes += cborHeadBytes(Math.abs(value));
  } else if (Array.isArray(value)) {
    weight.bytes += cborHeadBytes(value.length);
    for (const entry of value) {
      addEncodedWeight(entry, weight);
    }
  } else if (typeof value === "object" && value !== null) {
    const entries = Object.entries(value);
    weight.bytes += cborHeadBytes(entries.length);
    for (const [key, entry] of entries) {
      addEncodedWeight(key, weight);
      addEncodedWeight(entry, weight);
    }
  } else {
    weight.bytes += 1;
  }
}

/** The hot-record share of one revision and its invocation ledger record. */
function revisionWeight(
  revision: WorkspaceRevision,
  ledger: WorkspaceInvocationRecord | undefined,
): EncodedWeight {
  const weight: EncodedWeight = { items: 0, bytes: 0 };
  addEncodedWeight(revision, weight);
  if (ledger !== undefined) {
    addEncodedWeight(ledger, weight);
  }
  return weight;
}

/**
 * Revoke read-only tickets once their revision leaves the pinning window.
 */
function revokeStaleReadOnlyTickets(state: WorkspaceAggregateState): void {
  const oldestPinnable = state.revision - WORKSPACE_HOT_RETENTION.pinnedRevisions + 1;
  state.materializationTickets = state.materializationTickets.filter(
    (ticket) => ticket.accessMode !== "read_only" || ticket.revision >= oldestPinnable,
  );
}

/**
 * Moves the oldest records beyond WORKSPACE_HOT_RETENTION into the archive,
 * within the session's insertion budget. Keep active leases and the queue
 * hot, plus a compact reference for each older pinned snapshot.
 */
async function compactHotState(
  state: WorkspaceAggregateState,
  session: ArchiveSession,
): Promise<void> {
  revokeStaleReadOnlyTickets(state);
  const pins = new Set(state.materializationTickets
    .filter((ticket) => ticket.accessMode === "read_only")
    .map((ticket) => ticket.revision));
  state.pinnedSnapshots = state.pinnedSnapshots.filter((pin) => pins.has(pin.revision));
  const port = session.port;
  if (port === undefined) {
    return;
  }
  const ledgerByRevision = new Map(
    state.invocationLedger.map((record) => [record.result.revision, record]),
  );
  const weights = state.revisions.map((revision) =>
    revisionWeight(revision, ledgerByRevision.get(revision.revision)));
  const hot: EncodedWeight = { items: 0, bytes: 0 };
  for (const weight of weights) {
    hot.items += weight.items;
    hot.bytes += weight.bytes;
  }
  // The window is bounded by count and by size. The current revision always
  // stays hot: it is the base of the next lease and of every new ticket.
  while (
    state.revisions.length > 1 &&
    (state.revisions.length > WORKSPACE_HOT_RETENTION.revisions ||
      hot.items > WORKSPACE_HOT_RETENTION.revisionItems ||
      hot.bytes > WORKSPACE_HOT_RETENTION.revisionBytes)
  ) {
    const oldest = state.revisions[0];
    const weight = weights[0];
    if (oldest === undefined || weight === undefined) {
      break;
    }
    if (oldest.revision !== 0) {
      if (session.remaining < 2) {
        break;
      }
      const ledger = ledgerByRevision.get(oldest.revision);
      if (ledger === undefined || oldest.committedAt === null || oldest.workspaceCommitId === null) {
        workspaceError("FAILED_PRECONDITION", "revision is missing its invocation ledger record");
      }
      await port.putRow(
        archiveKey.invocation(ledger.invocationId),
        takeInvocation(state, ledger.invocationId, oldest.committedAt),
      );
      await port.putMarker(archiveKey.commitId(oldest.workspaceCommitId));
      session.remaining -= 2;
    }
    if (pins.has(oldest.revision)) {
      const { revision, rootDigest, invocationId } = oldest;
      state.pinnedSnapshots.push({ revision, rootDigest, invocationId });
    }
    state.revisions.shift();
    weights.shift();
    hot.items -= weight.items;
    hot.bytes -= weight.bytes;
  }

  const live = new Set<string>(state.writeQueue.map((entry) => entry.authority.invocationId));
  if (state.activeWriteLease !== null) {
    live.add(state.activeWriteLease.invocationId);
  }
  for (const record of state.leaseHistory) {
    if (record.status === "active" || record.status === "queued") {
      live.add(record.invocationId);
    }
  }
  const committed = new Set(state.invocationLedger.map((record) => record.invocationId));
  const terminal: string[] = [];
  const seen = new Set<string>();
  for (const invocationId of [
    ...state.leaseHistory.map((record) => record.invocationId),
    ...state.leaseConflicts.map((record) => record.invocationId),
  ]) {
    if (!seen.has(invocationId) && !live.has(invocationId) && !committed.has(invocationId)) {
      terminal.push(invocationId);
    }
    seen.add(invocationId);
  }
  for (const invocationId of terminal.slice(
    0,
    Math.max(0, terminal.length - WORKSPACE_HOT_RETENTION.terminalInvocations),
  )) {
    if (session.remaining < 1) {
      break;
    }
    await port.putRow(archiveKey.invocation(invocationId), takeInvocation(state, invocationId, null));
    session.remaining -= 1;
  }

  const referencedLeaseIds = new Set(state.writeQueue.map((entry) => entry.requestedLeaseId));
  if (state.activeWriteLease !== null) {
    referencedLeaseIds.add(state.activeWriteLease.leaseId);
  }
  state.knownLeaseIds = await archiveReservedIds(
    state.knownLeaseIds,
    referencedLeaseIds,
    WORKSPACE_HOT_RETENTION.knownLeaseIds,
    archiveKey.leaseId,
    session,
    port,
  );
  state.knownMaterializationTicketIds = await archiveReservedIds(
    state.knownMaterializationTicketIds,
    new Set([...state.materializationTickets.map((ticket) => ticket.ticketId), ...(state.pendingWriteSettlements?.ticketIds ?? [])]),
    WORKSPACE_HOT_RETENTION.knownMaterializationTicketIds,
    archiveKey.ticketId,
    session,
    port,
  );
  state.archive = port.anchor();
}

function grantQueueHead(
  state: WorkspaceAggregateState,
  queued: WorkspaceLeaseQueueEntry,
  now: number,
): WorkspaceWriteLease {
  const authority = queued.authority;
  const maximumHoldDeadline = checkedAdd(
    now,
    queued.requestedMaximumHoldMs,
    "maximum hold deadline",
  );
  const expiresAt = Math.min(
    checkedAdd(now, queued.requestedLeaseTtlMs, "initial lease expiry"),
    maximumHoldDeadline,
    authority.turnLeaseExpiresAt,
  );
  const lease: WorkspaceWriteLease = {
    leaseId: queued.requestedLeaseId,
    workspaceId: state.workspaceId,
    tenantId: authority.tenantId,
    userId: authority.userId,
    invocationId: authority.invocationId,
    requestDigest: authority.requestDigest,
    effectId: authority.effectId,
    sessionId: authority.sessionId,
    turnId: authority.turnId,
    sandboxId: queued.sandboxId,
    backend: queued.backend,
    baseRevision: state.revision,
    leaseGeneration: state.nextLeaseGeneration,
    dispatchAttempt: authority.dispatchAttempt,
    turnLeaseGeneration: authority.turnLeaseGeneration,
    placementGeneration: authority.placementGeneration,
    sandboxGeneration: authority.sandboxGeneration,
    projectionGeneration: queued.projectionGeneration,
    authorizationGeneration: authority.authorizationGeneration,
    admissionAuthority: authority,
    requestedLeaseTtlMs: queued.requestedLeaseTtlMs,
    requestedMaximumHoldMs: queued.requestedMaximumHoldMs,
    acquireDeadline: queued.acquireDeadline,
    waitPolicy: queued.waitPolicy,
    issuedAt: now,
    expiresAt,
    maximumHoldDeadline,
    renewalSequence: 0,
    enqueueSequence: queued.enqueueSequence,
    lastRenewal: null,
  };
  state.nextLeaseGeneration += 1;
  state.activeWriteLease = lease;
  setLeaseHistory(state, {
    invocationId: lease.invocationId,
    requestDigest: lease.requestDigest,
    effectService: lease.admissionAuthority.effectService,
    effectOperation: lease.admissionAuthority.effectOperation,
    effectId: lease.effectId,
    latestProjectionGeneration: lease.projectionGeneration,
    latestDispatchAttempt: lease.dispatchAttempt,
    latestLeaseGeneration: lease.leaseGeneration,
    latestEnqueueSequence: lease.enqueueSequence,
    status: "active",
  });
  return lease;
}

function advanceLeaseQueue(
  state: WorkspaceAggregateState,
  now: number,
  options: { readonly contendingInvocationId?: string } = {},
): { readonly changed: boolean; readonly promotedInvocationId: string | null } {
  let changed = false;
  if (state.activeWriteLease !== null && now >= state.activeWriteLease.expiresAt) {
    const expired = state.activeWriteLease;
    setLeaseHistory(state, {
      invocationId: expired.invocationId,
      requestDigest: expired.requestDigest,
      effectService: expired.admissionAuthority.effectService,
      effectOperation: expired.admissionAuthority.effectOperation,
      effectId: expired.effectId,
      latestProjectionGeneration: expired.projectionGeneration,
      latestDispatchAttempt: expired.dispatchAttempt,
      latestLeaseGeneration: expired.leaseGeneration,
      latestEnqueueSequence: expired.enqueueSequence,
      status: "expired",
    });
    dropWriteTicketsForLease(state, expired.leaseId);
    state.activeWriteLease = null;
    changed = true;
  }

  // Reap FIFO heads in queue order. A head whose admission was canceled or whose
  // acquire deadline elapsed is always reaped. A head whose turn lease has
  // expired is reaped only on behalf of a *different* live waiter contending for
  // the queue (`contendingInvocationId`): once the turn lease is gone the head
  // can never be granted a usable lease (`grantQueueHead` caps a granted lease
  // at `authority.turnLeaseExpiresAt`) and — critically — its holder can no
  // longer act on it, because `validatedAuthority` rejects any authority once
  // `now >= turnLeaseExpiresAt`. Leaving it at the head would strand every
  // waiter behind it until its (possibly far-future) acquire deadline.
  //
  // The turn-lease reap is deliberately contention-gated and never touches the
  // contender's own head. An uncontended waiter is preserved even past its
  // stored `turnLeaseExpiresAt`: a still-live holder can refresh the same
  // `turnLeaseGeneration` with an extended expiry on its next acquire, so the
  // stored snapshot is not by itself proof of lost authority. Reaping only when
  // a distinct waiter is actually blocked keeps that refresh path intact while
  // guaranteeing liveness under contention.
  const contendingInvocationId = options.contendingInvocationId;
  const reapHead = (): boolean => {
    const head = state.writeQueue[0];
    if (head === undefined) {
      return false;
    }
    let status: WorkspaceLeaseHistoryStatus;
    if (head.canceled === true) {
      status = "canceled";
    } else if (now >= head.acquireDeadline) {
      status = "timed_out";
    } else if (
      contendingInvocationId !== undefined &&
      head.authority.invocationId !== contendingInvocationId &&
      now >= head.authority.turnLeaseExpiresAt
    ) {
      status = "admission_expired";
    } else {
      return false;
    }
    state.writeQueue.shift();
    setLeaseHistory(state, {
      invocationId: head.authority.invocationId,
      requestDigest: head.authority.requestDigest,
      effectService: head.authority.effectService,
      effectOperation: head.authority.effectOperation,
      effectId: head.authority.effectId,
      latestProjectionGeneration: head.projectionGeneration,
      latestDispatchAttempt: head.authority.dispatchAttempt,
      latestLeaseGeneration:
        state.leaseHistory.find(
          (history) => history.invocationId === head.authority.invocationId,
        )?.latestLeaseGeneration ?? null,
      latestEnqueueSequence: head.enqueueSequence,
      status,
    });
    return true;
  };
  while (reapHead()) {
    changed = true;
  }

  return { changed, promotedInvocationId: null };
}

function queuePosition(state: WorkspaceAggregateState, enqueueSequence: number): number {
  const position = state.writeQueue.findIndex(
    (entry) => entry.enqueueSequence === enqueueSequence,
  );
  if (position === -1) {
    workspaceError("FAILED_PRECONDITION", "queued lease admission disappeared");
  }
  return position + 1;
}

function committedResult(
  state: WorkspaceAggregateState,
  next: WorkspaceAggregateState,
  outcome: WorkspaceCommandOutcome,
  commandDigest: Digest,
): ApplyWorkspaceCommandResult {
  // applyWorkspaceCommand prunes, compacts and validates the mutated state.
  next.eventSequence = state.eventSequence + 1;
  return { state: next, outcome: structuredClone(outcome), commandDigest, replayed: false };
}

function noMutationResult(
  state: WorkspaceAggregateState,
  outcome: WorkspaceCommandOutcome,
  commandDigest: Digest,
  replayed: boolean,
): ApplyWorkspaceCommandResult {
  return { state, outcome: structuredClone(outcome), commandDigest, replayed };
}

function invocationRecord(
  state: WorkspaceAggregateState,
  invocationId: string,
): WorkspaceInvocationRecord | undefined {
  return state.invocationLedger.find((record) => record.invocationId === invocationId);
}

function assertSortedProtectionPermitIds(values: readonly string[]): string[] {
  if (!Array.isArray(values)) {
    workspaceError("INVALID_ARGUMENT", "pendingProtectionPermitIds must be an array");
  }
  const result = values.map((value, index) =>
    validatedIdentifier(value, `pendingProtectionPermitIds[${index}]`),
  );
  for (let index = 1; index < result.length; index += 1) {
    const previous = result[index - 1];
    const current = result[index];
    if (previous === undefined || current === undefined) {
      workspaceError("INVALID_ARGUMENT", "pendingProtectionPermitIds is sparse");
    }
    if (compareUtf8(previous, current) >= 0) {
      workspaceError(
        "INVALID_ARGUMENT",
        "pendingProtectionPermitIds must be a unique UTF-8-sorted set",
      );
    }
  }
  return result;
}

function validatedReferencedObjectDigests(
  values: readonly Digest[],
  rootDigest: Digest,
  field = "referencedObjectDigests",
): Digest[] {
  if (!Array.isArray(values) || values.length === 0) {
    workspaceError("FAILED_PRECONDITION", `${field} must declare the complete root closure`);
  }
  const result = values.map((value, index) => parseDigest(value, `${field}[${index}]`));
  for (let index = 1; index < result.length; index += 1) {
    const previous = result[index - 1];
    const current = result[index];
    if (previous === undefined || current === undefined || compareUtf8(previous, current) >= 0) {
      workspaceError("INVALID_ARGUMENT", `${field} must be a unique UTF-8-sorted set`);
    }
  }
  if (!result.includes(rootDigest)) {
    workspaceError("FAILED_PRECONDITION", `${field} does not include the new root digest`);
  }
  return result;
}

function validatedProtectionProofs(
  values: readonly WorkspaceProtectionProof[],
  state: WorkspaceAggregateState,
  referencedObjectDigests: readonly Digest[],
): WorkspaceProtectionProof[] {
  if (!Array.isArray(values) || values.length === 0) {
    workspaceError("FAILED_PRECONDITION", "a new root requires GC protection proofs");
  }
  const result = values.map((value, index) => {
    const record = validatedExactKeys(
      value,
      ["permitId", "tenantId", "objectDigest", "guardGeneration", "status"],
      `protectionProofs[${index}]`,
    );
    const permitId = validatedIdentifier(record.permitId, `protectionProofs[${index}].permitId`);
    const tenantId = validatedIdentifier(record.tenantId, `protectionProofs[${index}].tenantId`);
    const objectDigest = parseDigest(
      record.objectDigest,
      `protectionProofs[${index}].objectDigest`,
    );
    const guardGeneration = validatedInteger(
      record.guardGeneration,
      `protectionProofs[${index}].guardGeneration`,
      1,
    );
    if (record.status !== "protected") {
      workspaceError("FAILED_PRECONDITION", "GC protection proof is not protected");
    }
    if (tenantId !== state.tenantId) {
      workspaceError("PERMISSION_DENIED", "GC protection proof belongs to another tenant");
    }
    return { permitId, tenantId, objectDigest, guardGeneration, status: "protected" } as const;
  });
  for (let index = 1; index < result.length; index += 1) {
    if (compareUtf8(result[index - 1]?.permitId ?? "", result[index]?.permitId ?? "") >= 0) {
      workspaceError(
        "INVALID_ARGUMENT",
        "protectionProofs must be a unique permit-ID-sorted set",
      );
    }
  }
  const objectDigests = new Set<string>();
  for (const proof of result) {
    if (objectDigests.has(proof.objectDigest)) {
      workspaceError("INVALID_ARGUMENT", "protectionProofs contains a duplicate object digest");
    }
    objectDigests.add(proof.objectDigest);
  }
  if (
    objectDigests.size !== referencedObjectDigests.length ||
    referencedObjectDigests.some((digest) => !objectDigests.has(digest))
  ) {
    workspaceError(
      "FAILED_PRECONDITION",
      "GC protection proofs do not exactly cover the declared root closure",
    );
  }
  return result;
}

function protectionProofsEqual(
  left: readonly WorkspaceProtectionProof[],
  right: readonly WorkspaceProtectionProof[],
): boolean {
  return (
    left.length === right.length &&
    left.every(
      (proof, index) =>
        proof.permitId === right[index]?.permitId &&
        proof.tenantId === right[index]?.tenantId &&
        proof.objectDigest === right[index]?.objectDigest &&
        proof.guardGeneration === right[index]?.guardGeneration &&
        proof.status === right[index]?.status,
    )
  );
}

function fencesEqual(left: WorkspaceLeaseFence, right: WorkspaceLeaseFence): boolean {
  return (
    left.leaseId === right.leaseId &&
    left.invocationId === right.invocationId &&
    left.requestDigest === right.requestDigest &&
    left.effectId === right.effectId &&
    left.sessionId === right.sessionId &&
    left.sandboxId === right.sandboxId &&
    left.leaseGeneration === right.leaseGeneration &&
    left.dispatchAttempt === right.dispatchAttempt &&
    left.turnLeaseGeneration === right.turnLeaseGeneration &&
    left.placementGeneration === right.placementGeneration &&
    left.sandboxGeneration === right.sandboxGeneration &&
    left.projectionGeneration === right.projectionGeneration &&
    left.authorizationGeneration === right.authorizationGeneration
  );
}

function authorityCanSettleFence(
  authority: WorkspaceAuthoritySnapshot,
  fence: WorkspaceLeaseFence,
): boolean {
  return (
    authority.invocationId === fence.invocationId &&
    authority.requestDigest === fence.requestDigest &&
    authority.effectId === fence.effectId &&
    authority.sessionId === fence.sessionId &&
    authority.sandboxId === fence.sandboxId &&
    authority.dispatchAttempt === fence.dispatchAttempt &&
    authority.turnLeaseGeneration === fence.turnLeaseGeneration &&
    authority.placementGeneration === fence.placementGeneration &&
    authority.sandboxGeneration === fence.sandboxGeneration &&
    authority.authorizationGeneration >= fence.authorizationGeneration
  );
}

function authorityMatchesTicket(
  authority: WorkspaceAuthoritySnapshot,
  ticket: WorkspaceMaterializationTicket,
): boolean {
  return (
    authorityIdentityMatches(authority, ticket.admissionAuthority) &&
    authority.tenantId === ticket.tenantId &&
    authority.userId === ticket.userId &&
    authority.invocationId === ticket.invocationId &&
    authority.requestDigest === ticket.requestDigest &&
    authority.effectId === ticket.effectId &&
    authority.sessionId === ticket.sessionId &&
    authority.turnId === ticket.turnId &&
    authority.sandboxId === ticket.sandboxId &&
    authority.backend === ticket.backend &&
    authority.dispatchAttempt === ticket.dispatchAttempt &&
    authority.turnLeaseGeneration === ticket.turnLeaseGeneration &&
    authority.placementGeneration === ticket.placementGeneration &&
    authority.sandboxGeneration === ticket.sandboxGeneration &&
    authority.authorizationGeneration === ticket.authorizationGeneration
  );
}

export function createWorkspaceState(
  input: CreateWorkspaceStateInput,
): WorkspaceAggregateState {
  validatedExactKeys(
    input,
    ["workspaceId", "tenantId", "initialRootDigest"],
    "create workspace input",
  );
  const initialRootDigest = parseDigest(input.initialRootDigest, "initialRootDigest");
  const state: WorkspaceAggregateState = {
    schemaVersion: WORKSPACE_STATE_SCHEMA_VERSION,
    workspaceId: validatedIdentifier(input.workspaceId, "workspaceId"),
    tenantId: validatedIdentifier(input.tenantId, "tenantId"),
    eventSequence: 0,
    revision: 0,
    rootDigest: initialRootDigest,
    revisions: [
      {
        revision: 0,
        parentRevision: null,
        rootDigest: initialRootDigest,
        workspaceCommitId: null,
        invocationId: null,
        requestDigest: null,
        referencedObjectDigests: [initialRootDigest],
        pendingProtectionPermitIds: [],
        committedAt: null,
      },
    ],
    pinnedSnapshots: [],
    nextLeaseGeneration: 1,
    nextLeaseEnqueueSequence: 0,
    activeWriteLease: null,
    writeQueue: [],
    leaseHistory: [],
    leaseConflicts: [],
    materializationTickets: [],
    knownLeaseIds: [],
    knownMaterializationTicketIds: [],
    invocationLedger: [],
    archive: emptyArchiveAnchor(),
  };
  assertWorkspaceInvariants(state);
  return state;
}

/**
 * Earlier schemas kept pinned revisions in the contiguous window. Retain
 * that window and any v4 archive anchor. Mutations detach pins as they
 * compact the window, within the usual per-command budget.
 */
export function migrateWorkspaceState(value: unknown): {
  readonly state: WorkspaceAggregateState;
  readonly migrated: boolean;
} {
  const record = validatedDataRecord(value, "stored workspace state");
  if (record.schemaVersion === WORKSPACE_STATE_SCHEMA_VERSION) {
    const state = value as WorkspaceAggregateState;
    assertWorkspaceInvariants(state);
    return { state, migrated: false };
  }
  if (
    (record.schemaVersion !== 3 && record.schemaVersion !== 4) ||
    Object.hasOwn(record, "pinnedSnapshots") ||
    Object.hasOwn(record, "archive") !== (record.schemaVersion === 4)
  ) {
    workspaceError("FAILED_PRECONDITION", "unsupported workspace state schemaVersion");
  }
  const state = {
    ...structuredClone(record),
    schemaVersion: WORKSPACE_STATE_SCHEMA_VERSION,
    ...(record.schemaVersion === 3 ? { archive: emptyArchiveAnchor() } : {}),
    pinnedSnapshots: [],
  } as unknown as WorkspaceAggregateState;
  assertWorkspaceInvariants(state);
  return { state, migrated: true };
}

function validateLeaseHistoryRecord(history: WorkspaceLeaseHistoryRecord): void {
  validatedExactKeys(
    history,
    [
      "invocationId",
      "requestDigest",
      "effectService",
      "effectOperation",
      "effectId",
      "latestProjectionGeneration",
      "latestDispatchAttempt",
      "latestLeaseGeneration",
      "latestEnqueueSequence",
      "status",
    ],
    "lease history",
  );
  validatedIdentifier(history.invocationId, "lease history invocationId");
  parseDigest(history.requestDigest, "lease history requestDigest");
  validatedEffectService(history.effectService, "lease history effectService");
  validatedIdentifier(history.effectOperation, "lease history effectOperation");
  validatedIdentifier(history.effectId, "lease history effectId");
  validatedInteger(
    history.latestProjectionGeneration,
    "lease history projection generation",
    0,
  );
  validatedInteger(history.latestDispatchAttempt, "lease history dispatch attempt", 1);
  validatedInteger(history.latestEnqueueSequence, "lease history enqueue sequence", 0);
  if (history.latestLeaseGeneration !== null) {
    validatedInteger(history.latestLeaseGeneration, "lease history generation", 1);
  }
  if (
    history.status !== "queued" &&
    history.status !== "active" &&
    history.status !== "canceled" &&
    history.status !== "timed_out" &&
    history.status !== "admission_expired" &&
    history.status !== "expired" &&
    history.status !== "released" &&
    history.status !== "committed"
  ) {
    workspaceError("FAILED_PRECONDITION", "lease history status is invalid");
  }
}

function validateLeaseConflictRecord(
  conflict: WorkspaceLeaseConflictRecord,
  state: WorkspaceAggregateState,
): {
  readonly invocationId: string;
  readonly requestDigest: Digest;
  readonly dispatchAttempt: number;
  readonly authority: WorkspaceAuthoritySnapshot;
} {
  validatedExactKeys(
    conflict,
    [
      "invocationId",
      "requestDigest",
      "dispatchAttempt",
      "authority",
      "requestedLeaseId",
      "sandboxId",
      "backend",
      "projectionGeneration",
      "requestedLeaseTtlMs",
      "requestedMaximumHoldMs",
      "acquireDeadline",
      "waitPolicy",
      "recordedAt",
      "outcome",
    ],
    "lease conflict",
  );
  const invocationId = validatedIdentifier(conflict.invocationId, "lease conflict invocationId");
  const requestDigest = parseDigest(conflict.requestDigest, "lease conflict requestDigest");
  const dispatchAttempt = validatedInteger(
    conflict.dispatchAttempt,
    "lease conflict dispatchAttempt",
    1,
  );
  const recordedAt = validatedInteger(conflict.recordedAt, "lease conflict recordedAt", 0);
  const authority = validatedAuthority(
    conflict.authority,
    state,
    "lease conflict authority",
    recordedAt,
    "workspace.write",
    "admission",
  );
  validatedIdentifier(conflict.requestedLeaseId, "lease conflict requestedLeaseId");
  validatedIdentifier(conflict.sandboxId, "lease conflict sandboxId");
  validatedBackend(conflict.backend, "lease conflict backend");
  validatedInteger(conflict.projectionGeneration, "lease conflict projectionGeneration", 0);
  const requestedLeaseTtlMs = validatedInteger(
    conflict.requestedLeaseTtlMs,
    "lease conflict requestedLeaseTtlMs",
    1,
  );
  const requestedMaximumHoldMs = validatedInteger(
    conflict.requestedMaximumHoldMs,
    "lease conflict requestedMaximumHoldMs",
    1,
  );
  const acquireDeadline = validatedInteger(
    conflict.acquireDeadline,
    "lease conflict acquireDeadline",
    1,
  );
  validatedExactKeys(
    conflict.outcome,
    ["kind", "holderSessionId", "leaseGeneration", "expiresAt"],
    "lease conflict outcome",
  );
  if (
    conflict.waitPolicy !== "fail" ||
    conflict.outcome.kind !== "write_lease_conflict" ||
    authority.invocationId !== invocationId ||
    authority.requestDigest !== requestDigest ||
    authority.dispatchAttempt !== dispatchAttempt ||
    authority.sandboxId !== conflict.sandboxId ||
    authority.backend !== conflict.backend ||
    requestedMaximumHoldMs < requestedLeaseTtlMs ||
    acquireDeadline <= recordedAt
  ) {
    workspaceError("FAILED_PRECONDITION", "lease conflict receipt is inconsistent");
  }
  validatedIdentifier(conflict.outcome.holderSessionId, "lease conflict holderSessionId");
  validatedInteger(conflict.outcome.leaseGeneration, "lease conflict leaseGeneration", 0);
  if (validatedInteger(conflict.outcome.expiresAt, "lease conflict expiresAt", 1) <= recordedAt) {
    workspaceError("FAILED_PRECONDITION", "lease conflict blocker was already expired");
  }
  return { invocationId, requestDigest, dispatchAttempt, authority };
}

function validateInvocationLedgerRecord(
  record: WorkspaceInvocationRecord,
  state: WorkspaceAggregateState,
) {
  validatedExactKeys(
    record,
    [
      "invocationId",
      "requestDigest",
      "baseRevision",
      "status",
      "result",
      "referencedObjectDigests",
      "pendingProtectionPermitIds",
      "protectionProofs",
      "materializationTicketId",
      "leaseFence",
      "commitAuthority",
    ],
    "invocation ledger record",
  );
  validatedExactKeys(
    record.result,
    ["workspaceCommitId", "revision", "rootDigest"],
    "invocation ledger result",
  );
  parseDigest(record.requestDigest, "invocation ledger requestDigest");
  validatedIdentifier(record.invocationId, "invocation ledger invocationId");
  validatedIdentifier(record.result.workspaceCommitId, "invocation ledger workspaceCommitId");
  const resultRevision = validatedInteger(
    record.result.revision,
    "invocation ledger revision",
    1,
  );
  parseDigest(record.result.rootDigest, "invocation ledger rootDigest");
  validatedInteger(record.baseRevision, "invocation ledger baseRevision", 0);
  validatedIdentifier(
    record.materializationTicketId,
    "invocation ledger materializationTicketId",
  );
  validatedFence(record.leaseFence, "invocation ledger leaseFence");
  const recordPermitIds = assertSortedProtectionPermitIds(
    record.pendingProtectionPermitIds,
  );
  const commitAuthority = validatedAuthority(
    record.commitAuthority,
    state,
    "invocation ledger commitAuthority",
    null,
    null,
    "settlement",
  );
  if (
    !authorityCanSettleFence(commitAuthority, record.leaseFence) ||
    commitAuthority.invocationId !== record.invocationId ||
    commitAuthority.requestDigest !== record.requestDigest
  ) {
    workspaceError("FAILED_PRECONDITION", "invocation ledger authority is inconsistent");
  }
  // The archive stores the ledger without a second copy of the revision.
  // Verify the full closure and its proofs on both hot and archived reads.
  if (record.status !== "committed" || record.baseRevision !== resultRevision - 1) {
    workspaceError("FAILED_PRECONDITION", "invocation ledger ancestry is inconsistent");
  }
  const referencedObjectDigests = validatedReferencedObjectDigests(
    record.referencedObjectDigests,
    record.result.rootDigest,
    "invocation ledger referencedObjectDigests",
  );
  const protectionProofs = validatedProtectionProofs(
    record.protectionProofs,
    state,
    referencedObjectDigests,
  );
  if (
    recordPermitIds.length !== protectionProofs.length ||
    recordPermitIds.some(
      (permitId, index) => permitId !== protectionProofs[index]?.permitId,
    ) ||
    !protectionProofsEqual(protectionProofs, record.protectionProofs)
  ) {
    workspaceError("FAILED_PRECONDITION", "invocation protection proof is inconsistent");
  }
  return { resultRevision, commitAuthority, recordPermitIds, referencedObjectDigests };
}

export function assertWorkspaceInvariants(state: WorkspaceAggregateState): void {
  try {
    normalizeProtocolValue(state);
  } catch (error) {
    if (error instanceof ProtocolValidationError) {
      workspaceError("INVALID_ARGUMENT", `workspace state is not serializable: ${error.message}`);
    }
    throw error;
  }
  validatedExactKeys(
    state,
    [
      "schemaVersion",
      "workspaceId",
      "tenantId",
      "eventSequence",
      "revision",
      "rootDigest",
      "revisions",
      "pinnedSnapshots",
      "nextLeaseGeneration",
      "nextLeaseEnqueueSequence",
      "activeWriteLease",
      "writeQueue",
      "leaseHistory",
      "leaseConflicts",
      "materializationTickets",
      ...(state.pendingWriteSettlements === undefined ? [] : ["pendingWriteSettlements"]),
      "knownLeaseIds",
      "knownMaterializationTicketIds",
      "invocationLedger",
      "archive",
    ],
    "state",
  );
  if (state.schemaVersion !== WORKSPACE_STATE_SCHEMA_VERSION) {
    workspaceError("FAILED_PRECONDITION", "unsupported workspace state schemaVersion");
  }
  validatedIdentifier(state.workspaceId, "state.workspaceId");
  validatedIdentifier(state.tenantId, "state.tenantId");
  validatedInteger(state.eventSequence, "state.eventSequence", 0);
  validatedInteger(state.revision, "state.revision", 0);
  parseDigest(state.rootDigest, "state.rootDigest");
  validatedInteger(state.nextLeaseGeneration, "state.nextLeaseGeneration", 1);
  validatedInteger(
    state.nextLeaseEnqueueSequence,
    "state.nextLeaseEnqueueSequence",
    0,
  );
  for (const [field, value] of [
    ["revisions", state.revisions],
    ["pinnedSnapshots", state.pinnedSnapshots],
    ["writeQueue", state.writeQueue],
    ["leaseHistory", state.leaseHistory],
    ["leaseConflicts", state.leaseConflicts],
    ["materializationTickets", state.materializationTickets],
    ["knownLeaseIds", state.knownLeaseIds],
    ["knownMaterializationTicketIds", state.knownMaterializationTicketIds],
    ["invocationLedger", state.invocationLedger],
  ] as const) {
    if (!Array.isArray(value)) {
      workspaceError("INVALID_ARGUMENT", `state.${field} must be an array`);
    }
  }

  validatedArchiveAnchor(state.archive);
  // Hot revisions are a contiguous window ending at the current revision; older
  // revisions and their ledger records live in the archive.
  const firstHotRevision = state.revisions[0]?.revision;
  if (
    firstHotRevision === undefined ||
    !Number.isSafeInteger(firstHotRevision) ||
    firstHotRevision < 0 ||
    state.revisions.length !== state.revision - firstHotRevision + 1
  ) {
    workspaceError("FAILED_PRECONDITION", "revision history is not contiguous");
  }
  for (const [offset, revision] of state.revisions.entries()) {
    const index = firstHotRevision + offset;
    validatedExactKeys(
      revision,
      [
        "revision",
        "parentRevision",
        "rootDigest",
        "workspaceCommitId",
        "invocationId",
        "requestDigest",
        "referencedObjectDigests",
        "pendingProtectionPermitIds",
        "committedAt",
      ],
      `state.revisions[${index}]`,
    );
    if (revision.revision !== index || revision.parentRevision !== (index === 0 ? null : index - 1)) {
      workspaceError("FAILED_PRECONDITION", "revision ancestry is not immutable and contiguous");
    }
    parseDigest(revision.rootDigest, `state.revisions[${index}].rootDigest`);
    validatedReferencedObjectDigests(
      revision.referencedObjectDigests,
      revision.rootDigest,
      `state.revisions[${index}].referencedObjectDigests`,
    );
    assertSortedProtectionPermitIds(revision.pendingProtectionPermitIds);
    if (index === 0) {
      if (
        revision.workspaceCommitId !== null ||
        revision.invocationId !== null ||
        revision.requestDigest !== null ||
        revision.committedAt !== null ||
        revision.referencedObjectDigests.length !== 1 ||
        revision.referencedObjectDigests[0] !== revision.rootDigest ||
        revision.pendingProtectionPermitIds.length !== 0
      ) {
        workspaceError("FAILED_PRECONDITION", "genesis revision has mutation metadata");
      }
    } else {
      validatedIdentifier(revision.workspaceCommitId, "revision.workspaceCommitId");
      validatedIdentifier(revision.invocationId, "revision.invocationId");
      parseDigest(revision.requestDigest, "revision.requestDigest");
      validatedInteger(revision.committedAt, "revision.committedAt", 0);
    }
  }
  if (state.revisions.at(-1)?.rootDigest !== state.rootDigest) {
    workspaceError("FAILED_PRECONDITION", "current root does not match the current revision");
  }

  const knownLeaseIds = new Set<string>();
  for (const leaseId of state.knownLeaseIds) {
    const validated = validatedIdentifier(leaseId, "state.knownLeaseIds[]");
    if (knownLeaseIds.has(validated)) {
      workspaceError("FAILED_PRECONDITION", "known lease ID was duplicated");
    }
    knownLeaseIds.add(validated);
  }

  let maximumLeaseGeneration = 0;
  let maximumEnqueueSequence = -1;
  if (state.activeWriteLease !== null) {
    const lease = state.activeWriteLease;
    validatedExactKeys(
      lease,
      [
        "leaseId",
        "workspaceId",
        "tenantId",
        "userId",
        "invocationId",
        "requestDigest",
        "effectId",
        "sessionId",
        "turnId",
        "sandboxId",
        "backend",
        "baseRevision",
        "leaseGeneration",
        "dispatchAttempt",
        "turnLeaseGeneration",
        "placementGeneration",
        "sandboxGeneration",
        "projectionGeneration",
        "authorizationGeneration",
        "admissionAuthority",
        "requestedLeaseTtlMs",
        "requestedMaximumHoldMs",
        "acquireDeadline",
        "waitPolicy",
        "issuedAt",
        "expiresAt",
        "maximumHoldDeadline",
        "renewalSequence",
        "enqueueSequence",
        "lastRenewal",
      ],
      "active lease",
    );
    if (!knownLeaseIds.has(lease.leaseId)) {
      workspaceError("FAILED_PRECONDITION", "active lease ID is not reserved");
    }
    if (lease.workspaceId !== state.workspaceId || lease.tenantId !== state.tenantId) {
      workspaceError("FAILED_PRECONDITION", "active lease belongs to another workspace");
    }
    const admissionAuthority = validatedAuthority(
      lease.admissionAuthority,
      state,
      "active lease admission authority",
      null,
      "workspace.write",
      "admission",
    );
    if (!authorityMatchesLease(admissionAuthority, lease)) {
      workspaceError("FAILED_PRECONDITION", "active lease admission authority is inconsistent");
    }
    parseDigest(lease.requestDigest, "active lease requestDigest");
    validatedIdentifier(lease.leaseId, "active lease leaseId");
    validatedIdentifier(lease.userId, "active lease userId");
    validatedIdentifier(lease.invocationId, "active lease invocationId");
    validatedIdentifier(lease.effectId, "active lease effectId");
    validatedIdentifier(lease.sessionId, "active lease sessionId");
    validatedIdentifier(lease.turnId, "active lease turnId");
    validatedIdentifier(lease.sandboxId, "active lease sandboxId");
    validatedBackend(lease.backend, "active lease backend");
    validatedInteger(lease.baseRevision, "active lease baseRevision", 0);
    validatedInteger(lease.leaseGeneration, "active lease generation", 1);
    validatedInteger(lease.dispatchAttempt, "active lease dispatchAttempt", 1);
    validatedInteger(lease.turnLeaseGeneration, "active lease turnLeaseGeneration", 0);
    validatedInteger(lease.placementGeneration, "active lease placementGeneration", 0);
    validatedInteger(lease.sandboxGeneration, "active lease sandboxGeneration", 0);
    validatedInteger(lease.projectionGeneration, "active lease projectionGeneration", 0);
    validatedInteger(
      lease.authorizationGeneration,
      "active lease authorizationGeneration",
      0,
    );
    validatedInteger(lease.enqueueSequence, "active lease enqueueSequence", 0);
    const requestedLeaseTtlMs = validatedInteger(
      lease.requestedLeaseTtlMs,
      "active lease requestedLeaseTtlMs",
      1,
    );
    const requestedMaximumHoldMs = validatedInteger(
      lease.requestedMaximumHoldMs,
      "active lease requestedMaximumHoldMs",
      1,
    );
    const issuedAt = validatedInteger(lease.issuedAt, "active lease issuedAt", 0);
    const expiresAt = validatedInteger(lease.expiresAt, "active lease expiresAt", 1);
    const maximumHoldDeadline = validatedInteger(
      lease.maximumHoldDeadline,
      "active lease maximumHoldDeadline",
      1,
    );
    validatedInteger(lease.acquireDeadline, "active lease acquireDeadline", 1);
    validatedInteger(lease.renewalSequence, "active lease renewalSequence", 0);
    if (
      requestedMaximumHoldMs < requestedLeaseTtlMs ||
      (lease.waitPolicy !== "queue" && lease.waitPolicy !== "fail") ||
      issuedAt >= expiresAt ||
      expiresAt > maximumHoldDeadline ||
      expiresAt > admissionAuthority.turnLeaseExpiresAt ||
      maximumHoldDeadline !==
        checkedAdd(issuedAt, requestedMaximumHoldMs, "active lease maximum hold deadline") ||
      lease.acquireDeadline <= issuedAt
    ) {
      workspaceError("FAILED_PRECONDITION", "active lease time bounds are invalid");
    }
    if (lease.baseRevision !== state.revision) {
      workspaceError("FAILED_PRECONDITION", "active lease base revision is not current");
    }
    if (lease.lastRenewal !== null) {
      const receipt = validatedExactKeys(
        lease.lastRenewal,
        ["renewalSequence", "requestedLeaseTtlMs", "expiresAt"],
        "active lease renewal receipt",
      );
      validatedInteger(
        receipt.renewalSequence,
        "active lease renewal receipt sequence",
        1,
      );
      validatedInteger(
        receipt.requestedLeaseTtlMs,
        "active lease renewal receipt requestedLeaseTtlMs",
        1,
      );
      validatedInteger(receipt.expiresAt, "active lease renewal receipt expiresAt", 1);
    }
    if (
      (lease.renewalSequence === 0) !== (lease.lastRenewal === null) ||
      (lease.lastRenewal !== null &&
        (lease.lastRenewal.renewalSequence !== lease.renewalSequence ||
          lease.lastRenewal.expiresAt !== lease.expiresAt))
    ) {
      workspaceError("FAILED_PRECONDITION", "active lease renewal receipt is inconsistent");
    }
    maximumLeaseGeneration = lease.leaseGeneration;
    maximumEnqueueSequence = lease.enqueueSequence;
  }

  const queuedInvocations = new Set<string>();
  let previousEnqueueSequence = -1;
  for (const entry of state.writeQueue) {
    validatedExactKeys(
      entry,
      [
        "authority",
        "requestedLeaseId",
        "sandboxId",
        "backend",
        "projectionGeneration",
        "requestedLeaseTtlMs",
        "requestedMaximumHoldMs",
        "acquireDeadline",
        "waitPolicy",
        "enqueueSequence",
        "canceled",
      ],
      "queued lease",
    );
    const authority = validatedAuthority(
      entry.authority,
      state,
      "queued authority",
      null,
      "workspace.write",
      "admission",
    );
    if (queuedInvocations.has(authority.invocationId)) {
      workspaceError("FAILED_PRECONDITION", "an invocation appears twice in the lease queue");
    }
    queuedInvocations.add(authority.invocationId);
    validatedIdentifier(entry.requestedLeaseId, "queued requestedLeaseId");
    validatedIdentifier(entry.sandboxId, "queued sandboxId");
    validatedBackend(entry.backend, "queued backend");
    validatedInteger(entry.projectionGeneration, "queued projectionGeneration", 0);
    validatedInteger(entry.requestedLeaseTtlMs, "queued requestedLeaseTtlMs", 1);
    validatedInteger(entry.requestedMaximumHoldMs, "queued requestedMaximumHoldMs", 1);
    validatedInteger(entry.acquireDeadline, "queued acquireDeadline", 1);
    validatedInteger(entry.enqueueSequence, "queued enqueueSequence", 0);
    if (
      entry.requestedMaximumHoldMs < entry.requestedLeaseTtlMs ||
      (entry.waitPolicy !== "queue" && entry.waitPolicy !== "fail") ||
      typeof entry.canceled !== "boolean" ||
      authority.sandboxId !== entry.sandboxId ||
      authority.backend !== entry.backend
    ) {
      workspaceError("FAILED_PRECONDITION", "queued lease admission is invalid");
    }
    if (state.activeWriteLease?.invocationId === authority.invocationId) {
      workspaceError("FAILED_PRECONDITION", "the active lease owner is also queued");
    }
    if (entry.enqueueSequence <= previousEnqueueSequence) {
      workspaceError("FAILED_PRECONDITION", "lease queue is not strict FIFO");
    }
    previousEnqueueSequence = entry.enqueueSequence;
    maximumEnqueueSequence = Math.max(maximumEnqueueSequence, entry.enqueueSequence);
    if (!knownLeaseIds.has(entry.requestedLeaseId)) {
      workspaceError("FAILED_PRECONDITION", "queued lease ID is not reserved");
    }
  }

  const historyInvocations = new Set<string>();
  const leaseHistoryByInvocation = new Map<string, WorkspaceLeaseHistoryRecord>();
  for (const history of state.leaseHistory) {
    validateLeaseHistoryRecord(history);
    if (historyInvocations.has(history.invocationId)) {
      workspaceError("FAILED_PRECONDITION", "lease history contains a duplicate invocation");
    }
    historyInvocations.add(history.invocationId);
    maximumEnqueueSequence = Math.max(
      maximumEnqueueSequence,
      history.latestEnqueueSequence,
    );
    if (history.latestLeaseGeneration !== null) {
      maximumLeaseGeneration = Math.max(
        maximumLeaseGeneration,
        history.latestLeaseGeneration,
      );
    }
    leaseHistoryByInvocation.set(history.invocationId, history);
  }
  if (state.nextLeaseGeneration <= maximumLeaseGeneration) {
    workspaceError("FAILED_PRECONDITION", "next lease generation is not monotonic");
  }
  if (state.nextLeaseEnqueueSequence <= maximumEnqueueSequence) {
    workspaceError("FAILED_PRECONDITION", "next lease enqueue sequence is not monotonic");
  }
  if (state.activeWriteLease !== null) {
    const activeHistory = leaseHistoryByInvocation.get(state.activeWriteLease.invocationId);
    if (
      activeHistory === undefined ||
      activeHistory.status !== "active" ||
      activeHistory.requestDigest !== state.activeWriteLease.requestDigest ||
      activeHistory.effectService !==
        state.activeWriteLease.admissionAuthority.effectService ||
      activeHistory.effectOperation !==
        state.activeWriteLease.admissionAuthority.effectOperation ||
      activeHistory.effectId !== state.activeWriteLease.effectId ||
      activeHistory.latestLeaseGeneration !== state.activeWriteLease.leaseGeneration ||
      activeHistory.latestDispatchAttempt !== state.activeWriteLease.dispatchAttempt ||
      activeHistory.latestEnqueueSequence !== state.activeWriteLease.enqueueSequence ||
      activeHistory.latestProjectionGeneration !==
        state.activeWriteLease.projectionGeneration
    ) {
      workspaceError("FAILED_PRECONDITION", "active lease history is inconsistent");
    }
  }
  for (const queued of state.writeQueue) {
    const history = leaseHistoryByInvocation.get(queued.authority.invocationId);
    if (
      history === undefined ||
      history.status !== (queued.canceled ? "canceled" : "queued") ||
      history.requestDigest !== queued.authority.requestDigest ||
      history.effectService !== queued.authority.effectService ||
      history.effectOperation !== queued.authority.effectOperation ||
      history.effectId !== queued.authority.effectId ||
      history.latestDispatchAttempt !== queued.authority.dispatchAttempt ||
      history.latestProjectionGeneration !== queued.projectionGeneration ||
      history.latestEnqueueSequence !== queued.enqueueSequence
    ) {
      workspaceError("FAILED_PRECONDITION", "queued lease history is inconsistent");
    }
  }

  const conflictAttempts = new Set<string>();
  const conflictDigests = new Map<string, Digest>();
  const conflictEffectIdentities = new Map<
    string,
    {
      readonly effectService: EffectService;
      readonly effectOperation: string;
      readonly effectId: string;
    }
  >();
  for (const conflict of state.leaseConflicts) {
    const { invocationId, requestDigest, dispatchAttempt, authority } =
      validateLeaseConflictRecord(conflict, state);
    const conflictKey = `${invocationId}\u0000${dispatchAttempt}`;
    if (conflictAttempts.has(conflictKey)) {
      workspaceError("FAILED_PRECONDITION", "lease conflict receipt was duplicated");
    }
    conflictAttempts.add(conflictKey);
    const priorDigest = conflictDigests.get(invocationId);
    if (priorDigest !== undefined && priorDigest !== requestDigest) {
      workspaceError("FAILED_PRECONDITION", "lease conflict invocation changed request digest");
    }
    conflictDigests.set(invocationId, requestDigest);
    const history = leaseHistoryByInvocation.get(invocationId);
    if (history !== undefined && history.requestDigest !== requestDigest) {
      workspaceError("FAILED_PRECONDITION", "lease conflict disagrees with lease history");
    }
    const priorEffectIdentity = conflictEffectIdentities.get(invocationId);
    if (
      priorEffectIdentity !== undefined &&
      (priorEffectIdentity.effectService !== authority.effectService ||
        priorEffectIdentity.effectOperation !== authority.effectOperation ||
        priorEffectIdentity.effectId !== authority.effectId)
    ) {
      workspaceError("FAILED_PRECONDITION", "lease conflict invocation changed effect identity");
    }
    conflictEffectIdentities.set(invocationId, {
      effectService: authority.effectService,
      effectOperation: authority.effectOperation,
      effectId: authority.effectId,
    });
    if (
      history !== undefined &&
      (history.effectService !== authority.effectService ||
        history.effectOperation !== authority.effectOperation ||
        history.effectId !== authority.effectId)
    ) {
      workspaceError("FAILED_PRECONDITION", "lease conflict disagrees with lease history");
    }
  }

  const knownTicketIds = new Set<string>();
  for (const ticketId of state.knownMaterializationTicketIds) {
    const validated = validatedIdentifier(ticketId, "known materialization ticket ID");
    if (knownTicketIds.has(validated)) {
      workspaceError("FAILED_PRECONDITION", "materialization ticket ID was reused");
    }
    knownTicketIds.add(validated);
  }
  const pins = new Map<number, WorkspacePinnedSnapshot>();
  const pinnedInvocations = new Set<string>();
  let previousPin = -1;
  for (const pin of state.pinnedSnapshots) {
    validatedExactKeys(pin, ["revision", "rootDigest", "invocationId"], "pinned snapshot");
    validatedInteger(pin.revision, "pinned snapshot revision", 0);
    parseDigest(pin.rootDigest, "pinned snapshot rootDigest");
    if (pin.revision <= previousPin || pin.revision >= firstHotRevision ||
      pin.revision <= state.revision - WORKSPACE_HOT_RETENTION.pinnedRevisions ||
      (pin.revision === 0) !== (pin.invocationId === null)) {
      workspaceError("FAILED_PRECONDITION", "pinned snapshot revision is inconsistent");
    }
    if (pin.invocationId !== null) {
      validatedIdentifier(pin.invocationId, "pinned snapshot invocationId");
      if (state.archive.size === 0 || invocationIsHot(state, pin.invocationId) || pinnedInvocations.has(pin.invocationId)) {
        workspaceError("FAILED_PRECONDITION", "pinned snapshot invocation is inconsistent");
      }
      pinnedInvocations.add(pin.invocationId);
    }
    previousPin = pin.revision;
    pins.set(pin.revision, pin);
  }
  const referencedPins = new Set<number>();
  const activeTicketIds = new Set<string>();
  for (const ticket of state.materializationTickets) {
    validatedExactKeys(
      ticket,
      [
        "ticketId",
        "accessMode",
        "workspaceId",
        "tenantId",
        "userId",
        "invocationId",
        "requestDigest",
        "effectId",
        "sessionId",
        "turnId",
        "sandboxId",
        "backend",
        "revision",
        "rootDigest",
        "leaseId",
        "leaseGeneration",
        "dispatchAttempt",
        "turnLeaseGeneration",
        "placementGeneration",
        "sandboxGeneration",
        "projectionGeneration",
        "authorizationGeneration",
        "issuedAt",
        "expiresAt",
        "requestedTicketTtlMs",
        "admissionAuthority",
      ],
      "materialization ticket",
    );
    if (!knownTicketIds.has(ticket.ticketId) || activeTicketIds.has(ticket.ticketId)) {
      workspaceError("FAILED_PRECONDITION", "materialization ticket identity is invalid");
    }
    activeTicketIds.add(ticket.ticketId);
    validatedIdentifier(ticket.ticketId, "materialization ticketId");
    validatedIdentifier(ticket.userId, "materialization userId");
    validatedIdentifier(ticket.invocationId, "materialization invocationId");
    parseDigest(ticket.requestDigest, "materialization requestDigest");
    validatedIdentifier(ticket.effectId, "materialization effectId");
    validatedIdentifier(ticket.sessionId, "materialization sessionId");
    validatedIdentifier(ticket.turnId, "materialization turnId");
    validatedIdentifier(ticket.sandboxId, "materialization sandboxId");
    validatedBackend(ticket.backend, "materialization backend");
    validatedInteger(ticket.revision, "materialization revision", 0);
    validatedInteger(ticket.dispatchAttempt, "materialization dispatchAttempt", 1);
    validatedInteger(ticket.turnLeaseGeneration, "materialization turnLeaseGeneration", 0);
    validatedInteger(ticket.placementGeneration, "materialization placementGeneration", 0);
    validatedInteger(ticket.sandboxGeneration, "materialization sandboxGeneration", 0);
    validatedInteger(ticket.projectionGeneration, "materialization projectionGeneration", 0);
    validatedInteger(
      ticket.authorizationGeneration,
      "materialization authorizationGeneration",
      0,
    );
    validatedInteger(ticket.issuedAt, "materialization issuedAt", 0);
    validatedInteger(ticket.expiresAt, "materialization expiresAt", 1);
    validatedInteger(
      ticket.requestedTicketTtlMs,
      "materialization requestedTicketTtlMs",
      1,
    );
    if (ticket.accessMode !== "read_only" && ticket.accessMode !== "read_write") {
      workspaceError("FAILED_PRECONDITION", "materialization access mode is invalid");
    }
    const ticketAuthority = validatedAuthority(
      ticket.admissionAuthority,
      state,
      "materialization admissionAuthority",
      null,
      ticket.accessMode === "read_write" ? "workspace.write" : "workspace.read",
      "admission",
    );
    if (!authorityMatchesTicket(ticketAuthority, ticket)) {
      workspaceError("FAILED_PRECONDITION", "materialization authority is inconsistent");
    }
    if (ticket.workspaceId !== state.workspaceId || ticket.tenantId !== state.tenantId) {
      workspaceError("FAILED_PRECONDITION", "materialization ticket scope is invalid");
    }
    const pin = ticket.accessMode === "read_only" ? pins.get(ticket.revision) : undefined;
    if (pin !== undefined) referencedPins.add(pin.revision);
    const revision = pin ?? hotRevision(state, ticket.revision);
    if (revision === undefined || revision.rootDigest !== ticket.rootDigest) {
      workspaceError("FAILED_PRECONDITION", "materialization ticket snapshot is not fixed");
    }
    if (
      ticket.issuedAt >= ticket.expiresAt ||
      ticket.expiresAt >
        checkedAdd(ticket.issuedAt, ticket.requestedTicketTtlMs, "materialization maximum expiry") ||
      ticket.expiresAt > ticketAuthority.turnLeaseExpiresAt
    ) {
      workspaceError("FAILED_PRECONDITION", "materialization ticket time bounds are invalid");
    }
    if (
      ticket.accessMode === "read_only" &&
      (ticket.leaseId !== null || ticket.leaseGeneration !== null)
    ) {
      workspaceError("FAILED_PRECONDITION", "read-only materialization joined writer authority");
    }
    if (
      ticket.accessMode === "read_write" &&
      (ticket.leaseId === null || ticket.leaseGeneration === null)
    ) {
      workspaceError("FAILED_PRECONDITION", "write materialization lacks lease fencing");
    }
    if (
      ticket.accessMode === "read_write" &&
      (state.activeWriteLease === null ||
        ticket.leaseId !== state.activeWriteLease.leaseId ||
        ticket.leaseGeneration !== state.activeWriteLease.leaseGeneration ||
        ticket.sandboxId !== state.activeWriteLease.sandboxId ||
        ticket.sandboxGeneration !== state.activeWriteLease.sandboxGeneration ||
        ticket.projectionGeneration !== state.activeWriteLease.projectionGeneration ||
        ticket.expiresAt > state.activeWriteLease.expiresAt)
    ) {
      workspaceError("FAILED_PRECONDITION", "write materialization is not actively fenced");
    }
  }

  if (state.pendingWriteSettlements !== undefined) {
    const pending = state.pendingWriteSettlements;
    validatedExactKeys(pending, ["leaseId", "leaseGeneration", "ticketIds"], "pending write settlements");
    if (!state.activeWriteLease || pending.leaseId !== state.activeWriteLease.leaseId ||
      pending.leaseGeneration !== state.activeWriteLease.leaseGeneration || !Array.isArray(pending.ticketIds) ||
      pending.ticketIds.length < 1 || pending.ticketIds.length > WORKSPACE_HOT_RETENTION.unarchivedWriteTickets ||
      new Set(pending.ticketIds).size !== pending.ticketIds.length ||
      pending.ticketIds.some((id) => !knownTicketIds.has(id) || activeTicketIds.has(id))) {
      workspaceError("FAILED_PRECONDITION", "pending write settlements do not match the active lease");
    }
  }

  if (referencedPins.size !== pins.size) {
    workspaceError("FAILED_PRECONDITION", "pinned snapshot has no read-only ticket");
  }

  const invocationIds = new Set<string>();
  const commitIds = new Set<string>();
  const invocationLedgerByRevision = new Map<number, WorkspaceInvocationRecord>();
  for (const record of state.invocationLedger) {
    const { resultRevision, commitAuthority, recordPermitIds, referencedObjectDigests } =
      validateInvocationLedgerRecord(record, state);
    if (invocationIds.has(record.invocationId) || commitIds.has(record.result.workspaceCommitId)) {
      workspaceError("FAILED_PRECONDITION", "workspace invocation ledger identity was reused");
    }
    invocationIds.add(record.invocationId);
    commitIds.add(record.result.workspaceCommitId);
    if (
      state.activeWriteLease?.invocationId === record.invocationId ||
      queuedInvocations.has(record.invocationId)
    ) {
      workspaceError("FAILED_PRECONDITION", "a committed invocation still has writer authority");
    }
    const revision = hotRevision(state, resultRevision);
    if (
      revision === undefined ||
      revision.invocationId !== record.invocationId ||
      revision.requestDigest !== record.requestDigest ||
      revision.workspaceCommitId !== record.result.workspaceCommitId ||
      revision.rootDigest !== record.result.rootDigest ||
      record.baseRevision !== revision.parentRevision
    ) {
      workspaceError("FAILED_PRECONDITION", "invocation ledger result is not revision-backed");
    }
    if (
      referencedObjectDigests.length !== revision.referencedObjectDigests.length ||
      referencedObjectDigests.some(
        (digest, index) => digest !== revision.referencedObjectDigests[index],
      )
    ) {
      workspaceError("FAILED_PRECONDITION", "invocation root closure does not match revision");
    }
    if (
      recordPermitIds.length !==
        revision.pendingProtectionPermitIds.length ||
      recordPermitIds.some(
        (permitId, index) => permitId !== revision.pendingProtectionPermitIds[index],
      )
    ) {
      workspaceError("FAILED_PRECONDITION", "invocation protection permits do not match revision");
    }
    const committedHistory = leaseHistoryByInvocation.get(record.invocationId);
    if (
      committedHistory === undefined ||
      committedHistory.status !== "committed" ||
      committedHistory.requestDigest !== record.requestDigest ||
      committedHistory.effectService !== commitAuthority.effectService ||
      committedHistory.effectOperation !== commitAuthority.effectOperation ||
      committedHistory.effectId !== commitAuthority.effectId ||
      committedHistory.latestDispatchAttempt !== record.leaseFence.dispatchAttempt ||
      committedHistory.latestLeaseGeneration !== record.leaseFence.leaseGeneration ||
      committedHistory.latestProjectionGeneration !== record.leaseFence.projectionGeneration
    ) {
      workspaceError("FAILED_PRECONDITION", "committed lease history is inconsistent");
    }
    invocationLedgerByRevision.set(resultRevision, record);
  }
  for (const revision of state.revisions) {
    if (revision.revision === 0) continue;
    const record = invocationLedgerByRevision.get(revision.revision);
    if (
      record === undefined ||
      record.invocationId !== revision.invocationId ||
      record.requestDigest !== revision.requestDigest ||
      record.result.workspaceCommitId !== revision.workspaceCommitId ||
      record.result.rootDigest !== revision.rootDigest ||
      record.referencedObjectDigests.length !== revision.referencedObjectDigests.length ||
      record.referencedObjectDigests.some(
        (digest, index) => digest !== revision.referencedObjectDigests[index],
      )
    ) {
      workspaceError("FAILED_PRECONDITION", "revision is missing its invocation ledger record");
    }
  }
  for (const history of state.leaseHistory) {
    if (
      history.status === "committed" &&
      !invocationIds.has(history.invocationId)
    ) {
      workspaceError("FAILED_PRECONDITION", "committed lease history lacks a ledger record");
    }
  }
}

export function lookupWorkspaceInvocation(
  state: WorkspaceAggregateState,
  invocationIdInput: string,
  requestDigestInput: Digest,
  authorityInput: WorkspaceAuthoritySnapshot,
  now: number,
  // The archived facts for an invocation that is no longer hot, read with
  // readArchivedWorkspaceInvocation. Required once the cell archived anything.
  archived: WorkspaceArchivedInvocation | null | undefined = undefined,
): WorkspaceInvocationRecord | null {
  assertWorkspaceInvariants(state);
  validatedInteger(now, "now", 0);
  const authority = validatedAuthority(
    authorityInput,
    state,
    "authority",
    now,
    null,
    "settlement",
  );
  if (authority.effectService !== "workspace") {
    workspaceError(
      "PERMISSION_DENIED",
      "only a workspace effect can recover a Workspace invocation",
    );
  }
  const invocationId = validatedIdentifier(invocationIdInput, "invocationId");
  const requestDigest = parseDigest(requestDigestInput, "requestDigest");
  if (authority.invocationId !== invocationId || authority.requestDigest !== requestDigest) {
    workspaceError("PERMISSION_DENIED", "settlement authority does not match the lookup target");
  }
  const record = invocationRecord(state, invocationId) ??
    resolvedArchivedInvocation(state, invocationId, archived)?.ledger ??
    undefined;
  if (record === undefined) {
    return null;
  }
  if (record.requestDigest !== requestDigest) {
    workspaceError(
      "IDEMPOTENCY_CONFLICT",
      `invocationId ${invocationId} was reused with a different request digest`,
    );
  }
  if (!stableSettlementIdentityMatches(authority, record.commitAuthority)) {
    workspaceError("STALE_GENERATION", "settlement authority is stale");
  }
  return structuredClone(record);
}

export async function applyWorkspaceCommand(
  state: WorkspaceAggregateState,
  command: WorkspaceCommand,
  context?: WorkspaceApplyContext,
): Promise<ApplyWorkspaceCommandResult> {
  assertWorkspaceInvariants(state);
  const port = context?.archive;
  if (port !== undefined && !archiveAnchorsEqual(port.anchor(), state.archive)) {
    workspaceError("FAILED_PRECONDITION", "the Workspace archive does not match the state anchor");
  }
  const session: ArchiveSession = {
    port,
    remaining: validatedInteger(
      context?.archiveMoveBudget ?? WORKSPACE_HOT_RETENTION.archiveMovesPerCommand,
      "archiveMoveBudget",
      0,
    ),
  };
  const result = await applyCommandToHotState(state, command, context?.transactionTime, session);
  if (result.state === state) {
    if (port !== undefined && !archiveAnchorsEqual(port.anchor(), state.archive)) {
      workspaceError("FAILED_PRECONDITION", "a non-mutating Workspace command changed the archive");
    }
    return result;
  }
  // Both operations share one archive insertion budget and transaction.
  await pruneExpiredTickets(result.state, context?.transactionTime ?? command.now, session);
  await compactHotState(result.state, session);
  assertWorkspaceInvariants(result.state);
  return result;
}

async function applyCommandToHotState(
  state: WorkspaceAggregateState,
  command: WorkspaceCommand,
  transactionTime: number | undefined,
  session: ArchiveSession,
): Promise<ApplyWorkspaceCommandResult> {
  const commandRecord = validatedDataRecord(command, "command");
  let commandFields: readonly string[];
  switch (commandRecord.kind) {
    case "acquire_write_lease":
      commandFields = [
        "kind",
        "expectedEventSequence",
        "now",
        "authority",
        "requestedLeaseId",
        "sandboxId",
        "backend",
        "projectionGeneration",
        "requestedLeaseTtlMs",
        "requestedMaximumHoldMs",
        "acquireDeadline",
        "waitPolicy",
      ];
      break;
    case "renew_write_lease":
      commandFields = [
        "kind",
        "expectedEventSequence",
        "now",
        "leaseFence",
        "nextRenewalSequence",
        "requestedLeaseTtlMs",
        "authority",
      ];
      break;
    case "release_write_lease":
      commandFields = ["kind", "expectedEventSequence", "now", "leaseFence", "authority"];
      break;
    case "cancel_write_lease_request":
      commandFields = [
        "kind",
        "expectedEventSequence",
        "now",
        "invocationId",
        "requestDigest",
        "authority",
      ];
      break;
    case "reconcile_write_queue":
      commandFields = ["kind", "expectedEventSequence", "now"];
      break;
    case "prepare_materialization":
      commandFields = [
        "kind",
        "expectedEventSequence",
        "now",
        "ticketId",
        "accessMode",
        "requestedRevision",
        "authority",
        "sandboxId",
        "backend",
        "projectionGeneration",
        "leaseFence",
        "ticketTtlMs",
      ];
      break;
    case "commit_workspace":
      commandFields = [
        "kind",
        "expectedEventSequence",
        "now",
        "materializationTicketId",
        "leaseFence",
        "baseRevision",
        "workspaceCommitId",
        "postExecutionRootDigest",
        "referencedObjectDigests",
        "protectionProofs",
        "authority",
      ];
      break;
    default:
      workspaceError("INVALID_ARGUMENT", "unknown workspace command kind");
  }
  validatedExactKeys(command, commandFields, "command");
  validatedInteger(command.expectedEventSequence, "expectedEventSequence", 0);
  validatedInteger(command.now, "now", 0);
  // Authority/expiry decisions use the host's trusted transaction time (mirrors the
  // session aggregate). command.now stays validated and part of the command
  // identity/digest and is only the fallback when no host context is supplied.
  // Exact original settlement snapshots replay at the recorded commit time.
  // Fresh commits and renewed recovery snapshots require live authority at the
  // trusted transaction time.
  const now = transactionTime ?? command.now;

  let commandDigest;
  try {
    commandDigest = await digestStructuredValue(
      "circulusd.state-app.workspace-command",
      WORKSPACE_COMMAND_SCHEMA_VERSION,
      command,
    );
  } catch (error) {
    if (error instanceof ProtocolValidationError) {
      workspaceError("INVALID_ARGUMENT", `command is not serializable: ${error.message}`);
    }
    throw error;
  }

  if (command.kind === "commit_workspace") {
    validatedFence(command.leaseFence);
    const hotPrior = invocationRecord(state, command.leaseFence.invocationId);
    // A committed invocation beyond the hot window still replays exactly.
    const archivedPrior = hotPrior === undefined
      ? await archivedInvocation(state, session.port, command.leaseFence.invocationId)
      : null;
    const prior = hotPrior ?? archivedPrior?.ledger ?? undefined;
    const priorCommittedAt = hotPrior === undefined
      ? archivedPrior?.committedAt
      : hotRevision(state, hotPrior.result.revision)?.committedAt;
    const snapshot = validatedAuthority(
      command.authority,
      state,
      "authority",
      null,
      null,
      "settlement",
    );
    const exactOriginalSnapshot = prior !== undefined && WORKSPACE_AUTHORITY_FIELDS.every(
      (field) => field === "effectivePermissions"
        ? snapshot.effectivePermissions.length === prior.commitAuthority.effectivePermissions.length &&
          snapshot.effectivePermissions.every(
            (permission, index) => permission === prior.commitAuthority.effectivePermissions[index],
          )
        : snapshot[field] === prior.commitAuthority[field],
    );
    const authorityTime = exactOriginalSnapshot ? validatedInteger(
      priorCommittedAt,
      "committed workspace revision time",
      0,
    ) : now;
    const authority = validatedAuthority(
      snapshot,
      state,
      "authority",
      authorityTime,
      null,
      "settlement",
    );
    const materializationTicketId = validatedIdentifier(
      command.materializationTicketId,
      "materializationTicketId",
    );
    const baseRevision = validatedInteger(command.baseRevision, "baseRevision", 0);
    const workspaceCommitId = validatedIdentifier(command.workspaceCommitId, "workspaceCommitId");
    const rootDigest = parseDigest(command.postExecutionRootDigest, "postExecutionRootDigest");
    const referencedObjectDigests = validatedReferencedObjectDigests(
      command.referencedObjectDigests,
      rootDigest,
    );
    const protectionProofs = validatedProtectionProofs(
      command.protectionProofs,
      state,
      referencedObjectDigests,
    );
    if (prior !== undefined) {
      if (prior.requestDigest !== command.leaseFence.requestDigest) {
        workspaceError(
          "IDEMPOTENCY_CONFLICT",
          `invocationId ${prior.invocationId} was reused with a different request digest`,
        );
      }
      if (
        !stableSettlementIdentityMatches(authority, prior.commitAuthority) ||
        !fencesEqual(command.leaseFence, prior.leaseFence)
      ) {
        workspaceError("STALE_GENERATION", "committed-ledger replay authority is stale");
      }
      if (
        materializationTicketId !== prior.materializationTicketId ||
        baseRevision !== prior.baseRevision ||
        workspaceCommitId !== prior.result.workspaceCommitId ||
        rootDigest !== prior.result.rootDigest ||
        referencedObjectDigests.length !== prior.referencedObjectDigests.length ||
        referencedObjectDigests.some(
          (digest, index) => digest !== prior.referencedObjectDigests[index],
        ) ||
        !protectionProofsEqual(protectionProofs, prior.protectionProofs)
      ) {
        workspaceError(
          "IDEMPOTENCY_CONFLICT",
          "committed workspace invocation was replayed with different inputs",
        );
      }
      return noMutationResult(
        state,
        { kind: "workspace_committed", result: prior.result },
        commandDigest,
        true,
      );
    }
    if (!authorityCanSettleFence(authority, command.leaseFence)) {
      workspaceError("STALE_GENERATION", "settlement authority does not match the lease fence");
    }
    if (authority.effectStatus === "externally_committed") {
      workspaceError(
        "FAILED_PRECONDITION",
        "externally committed authority requires an existing workspace ledger result",
      );
    }
  }

  if (command.kind === "acquire_write_lease") {
    const authority = validatedAcquireInputs(command, state, now);
    const archived = await archivedInvocation(state, session.port, authority.invocationId);
    const history = archived?.history ?? state.leaseHistory.find(
      (record) => record.invocationId === authority.invocationId,
    );
    if (history !== undefined && history !== null && history.requestDigest !== authority.requestDigest) {
      workspaceError(
        "IDEMPOTENCY_CONFLICT",
        `invocationId ${authority.invocationId} was reused with a different request digest`,
      );
    }
    const conflicts = archived?.conflicts ?? state.leaseConflicts.filter(
      (record) => record.invocationId === authority.invocationId,
    );
    if (conflicts.some((record) => record.requestDigest !== authority.requestDigest)) {
      workspaceError(
        "IDEMPOTENCY_CONFLICT",
        `invocationId ${authority.invocationId} was reused with a different request digest`,
      );
    }
    const conflict = conflicts.find(
      (record) => record.dispatchAttempt === authority.dispatchAttempt,
    );
    if (conflict !== undefined) {
      if (!acquireMatchesConflict(command, authority, conflict)) {
        workspaceError(
          "IDEMPOTENCY_CONFLICT",
          "fail-policy lease acquisition changed its durable receipt inputs",
        );
      }
      return noMutationResult(state, conflict.outcome, commandDigest, true);
    }
    const active = state.activeWriteLease;
    if (
      active !== null &&
      now < active.expiresAt &&
      active.invocationId === authority.invocationId
    ) {
      if (!authorityIdentityMatches(authority, active.admissionAuthority)) {
        workspaceError("STALE_GENERATION", "lease acquisition authority is stale");
      }
      if (!acquireMatchesLease(command, authority, active)) {
        workspaceError(
          "IDEMPOTENCY_CONFLICT",
          "idempotent lease acquisition changed its admission bounds",
        );
      }
      return noMutationResult(
        state,
        { kind: "write_lease_acquired", lease: active },
        commandDigest,
        true,
      );
    }
    const queued = state.writeQueue.find(
      (entry) => entry.authority.invocationId === authority.invocationId,
    );
    if (
      active !== null &&
      now < active.expiresAt &&
      queued !== undefined &&
      !queued.canceled &&
      now < queued.acquireDeadline &&
      // A longer turn lease must pass the event fence and persist below.
      authority.turnLeaseExpiresAt <= queued.authority.turnLeaseExpiresAt
    ) {
      if (!authorityCanRefreshQueuedAdmission(authority, queued.authority)) {
        workspaceError("STALE_GENERATION", "queued lease acquisition authority is stale");
      }
      if (!acquireMatchesQueue(command, authority, queued)) {
        workspaceError(
          "IDEMPOTENCY_CONFLICT",
          "idempotent queued acquisition changed its admission bounds",
        );
      }
      return noMutationResult(
        state,
        {
          kind: "write_lease_queued",
          invocationId: authority.invocationId,
          enqueueSequence: queued.enqueueSequence,
          queuePosition: queuePosition(state, queued.enqueueSequence),
        },
        commandDigest,
        true,
      );
    }
  }

  if (command.kind === "renew_write_lease") {
    validatedInteger(command.nextRenewalSequence, "nextRenewalSequence", 1);
    validatedInteger(command.requestedLeaseTtlMs, "requestedLeaseTtlMs", 1);
    const active = currentLeaseForFence(state, command.leaseFence);
    const authority = validatedAuthority(
      command.authority,
      state,
      "authority",
      now,
      "workspace.write",
      "admission",
    );
    if (!authorityMatchesLease(authority, active)) {
      workspaceError("STALE_GENERATION", "lease renewal authority is stale");
    }
    if (now >= active.expiresAt) {
      workspaceError("LEASE_EXPIRED", "the workspace write lease has expired");
    }
    if (command.nextRenewalSequence === active.renewalSequence) {
      const receipt = active.lastRenewal;
      if (
        receipt === null ||
        receipt.renewalSequence !== command.nextRenewalSequence ||
        receipt.requestedLeaseTtlMs !== command.requestedLeaseTtlMs
      ) {
        workspaceError(
          "IDEMPOTENCY_CONFLICT",
          "renewal sequence was retried with a different request",
        );
      }
      return noMutationResult(
        state,
        {
          kind: "write_lease_renewed",
          leaseId: active.leaseId,
          renewalSequence: receipt.renewalSequence,
          expiresAt: receipt.expiresAt,
        },
        commandDigest,
        true,
      );
    }
  }

  if (command.kind === "prepare_materialization") {
    const ticketId = validatedIdentifier(command.ticketId, "ticketId");
    const existing = state.materializationTickets.find(
      (ticket) => ticket.ticketId === ticketId,
    );
    if (existing !== undefined) {
      if (command.accessMode !== "read_only" && command.accessMode !== "read_write") {
        workspaceError("INVALID_ARGUMENT", "accessMode must be read_only or read_write");
      }
      const authority = validatedAuthority(
        command.authority,
        state,
        "authority",
        now,
        command.accessMode === "read_write" ? "workspace.write" : "workspace.read",
        "admission",
      );
      const sandboxId = validatedIdentifier(command.sandboxId, "sandboxId");
      const backend = validatedBackend(command.backend, "backend");
      const requestedRevision = validatedInteger(
        command.requestedRevision,
        "requestedRevision",
        0,
      );
      const projectionGeneration = validatedInteger(
        command.projectionGeneration,
        "projectionGeneration",
        0,
      );
      const ticketTtlMs = validatedInteger(command.ticketTtlMs, "ticketTtlMs", 1);
      if (authority.sandboxId !== sandboxId || authority.backend !== backend) {
        workspaceError("PERMISSION_DENIED", "authority sandbox scope does not match the request");
      }
      if (command.leaseFence !== null) {
        validatedFence(command.leaseFence);
      }
      if (!authorityMatchesTicket(authority, existing)) {
        workspaceError("STALE_GENERATION", "materialization replay authority is stale");
      }
      let currentLease: WorkspaceWriteLease | null = null;
      if (existing.accessMode === "read_write" && command.leaseFence !== null) {
        currentLease = currentLeaseForFence(state, command.leaseFence);
        if (now >= currentLease.expiresAt) {
          workspaceError("LEASE_EXPIRED", "the workspace write lease has expired");
        }
        if (!authorityMatchesLease(authority, currentLease)) {
          workspaceError("STALE_GENERATION", "materialization authority is stale");
        }
      }
      if (
        existing.accessMode !== command.accessMode ||
        existing.revision !== requestedRevision ||
        existing.invocationId !== authority.invocationId ||
        existing.requestDigest !== authority.requestDigest ||
        existing.effectId !== authority.effectId ||
        existing.sessionId !== authority.sessionId ||
        existing.dispatchAttempt !== authority.dispatchAttempt ||
        existing.turnLeaseGeneration !== authority.turnLeaseGeneration ||
        existing.placementGeneration !== authority.placementGeneration ||
        existing.sandboxGeneration !== authority.sandboxGeneration ||
        existing.authorizationGeneration !== authority.authorizationGeneration ||
        existing.sandboxId !== sandboxId ||
        existing.backend !== backend ||
        existing.projectionGeneration !== projectionGeneration ||
        existing.requestedTicketTtlMs !== ticketTtlMs ||
        (existing.accessMode === "read_only" && command.leaseFence !== null) ||
        (existing.accessMode === "read_write" &&
          (command.leaseFence === null ||
            existing.leaseId !== command.leaseFence.leaseId ||
            existing.leaseGeneration !== command.leaseFence.leaseGeneration))
      ) {
        workspaceError(
          "IDEMPOTENCY_CONFLICT",
          `materialization ticket ${command.ticketId} was reused`,
        );
      }
      if (now >= existing.expiresAt) {
        workspaceError("LEASE_EXPIRED", "the materialization ticket has expired");
      }
      if (existing.accessMode === "read_write") {
        if (command.leaseFence === null) {
          workspaceError("FAILED_PRECONDITION", "write materialization requires a lease fence");
        }
        if (currentLease === null) {
          workspaceError("FAILED_PRECONDITION", "write materialization lease disappeared");
        }
      }
      if (existing.accessMode === "read_only" &&
        !(await retainedReadSnapshot(state, session.port, existing.revision, now))) {
        workspaceError("FAILED_PRECONDITION", "read-only snapshot is no longer retained");
      }
      return noMutationResult(
        state,
        { kind: "materialization_prepared", ticket: existing },
        commandDigest,
        true,
      );
    }
    if (
      state.knownMaterializationTicketIds.includes(ticketId) ||
      await archivedTicket(state, session.port, ticketId) !== null
    ) {
      workspaceError(
        "ALREADY_EXISTS",
        `materialization ticket ${ticketId} is no longer live (consumed or expired)`,
      );
    }
  }

  if (command.expectedEventSequence !== state.eventSequence) {
    workspaceError(
      "CONFLICT",
      `expected eventSequence ${command.expectedEventSequence}, current is ${state.eventSequence}`,
    );
  }

  const next = structuredClone(state);

  switch (command.kind) {
    case "acquire_write_lease": {
      const authority = validatedAcquireInputs(command, next, now);
      // An uncommitted archived invocation resumes hot; a committed one is only
      // consulted, since it can never be admitted again.
      const archived = await archivedInvocation(next, session.port, authority.invocationId);
      if (archived !== null && archived.ledger === null) {
        await rehydrateInvocation(next, session, archived);
      }
      const advanced = advanceLeaseQueue(next, now, {
        contendingInvocationId: authority.invocationId,
      });
      const history = next.leaseHistory.find(
        (record) => record.invocationId === authority.invocationId,
      ) ?? archived?.history ?? undefined;
      const priorConflict = next.leaseConflicts.find(
        (record) => record.invocationId === authority.invocationId,
      ) ?? archived?.conflicts[0];
      if (
        (history !== undefined && history.requestDigest !== authority.requestDigest) ||
        (priorConflict !== undefined &&
          priorConflict.requestDigest !== authority.requestDigest)
      ) {
        workspaceError(
          "IDEMPOTENCY_CONFLICT",
          `invocationId ${authority.invocationId} was reused with a different request digest`,
        );
      }
      if (
        (history !== undefined &&
          (history.effectService !== authority.effectService ||
            history.effectOperation !== authority.effectOperation ||
            history.effectId !== authority.effectId)) ||
        (priorConflict !== undefined &&
          (priorConflict.authority.effectService !== authority.effectService ||
            priorConflict.authority.effectOperation !== authority.effectOperation ||
            priorConflict.authority.effectId !== authority.effectId))
      ) {
        workspaceError("STALE_GENERATION", "invocation effect identity changed between attempts");
      }
      if (history?.status === "committed") {
        workspaceError("ALREADY_EXISTS", `invocation ${authority.invocationId} already committed`);
      }

      const active = next.activeWriteLease;
      if (active?.invocationId === authority.invocationId) {
        if (!authorityIdentityMatches(authority, active.admissionAuthority)) {
          workspaceError("STALE_GENERATION", "promoted lease authority is stale");
        }
        if (!acquireMatchesLease(command, authority, active)) {
          workspaceError(
            "IDEMPOTENCY_CONFLICT",
            "promoted lease does not match the idempotent admission request",
          );
        }
        return committedResult(
          state,
          next,
          { kind: "write_lease_acquired", lease: active },
          commandDigest,
        );
      }

      const queuedIndex = next.writeQueue.findIndex(
        (entry) => entry.authority.invocationId === authority.invocationId,
      );
      const queued = next.writeQueue[queuedIndex];
      if (queued !== undefined) {
        if (queued.canceled || now >= queued.acquireDeadline) {
          workspaceError("FAILED_PRECONDITION", "the prior lease admission is no longer live");
        }
        if (!authorityCanRefreshQueuedAdmission(authority, queued.authority)) {
          workspaceError("STALE_GENERATION", "queued lease acquisition authority is stale");
        }
        if (!acquireMatchesQueue(command, authority, queued)) {
          workspaceError(
            "IDEMPOTENCY_CONFLICT",
            "idempotent queued acquisition changed its admission bounds",
          );
        }
        if (
          next.activeWriteLease === null &&
          next.writeQueue[0]?.enqueueSequence === queued.enqueueSequence
        ) {
          // A delayed retry cannot shorten the renewed lease or grant more
          // time than its own admission permits. Preserve the head for retry.
          if (authority.turnLeaseExpiresAt < queued.authority.turnLeaseExpiresAt) {
            workspaceError("FAILED_PRECONDITION", "promotion requires the current turn lease expiry");
          }
          const removed = next.writeQueue.shift();
          if (removed?.enqueueSequence !== queued.enqueueSequence) {
            workspaceError("FAILED_PRECONDITION", "FIFO lease head changed during admission");
          }
          const granted = grantQueueHead(next, { ...queued, authority }, now);
          return committedResult(
            state,
            next,
            { kind: "write_lease_acquired", lease: granted },
            commandDigest,
          );
        }
        // Preserve the FIFO slot and acquisition deadline. An older, still
        // valid admission must not shorten a lease already refreshed here.
        const extended = authority.turnLeaseExpiresAt > queued.authority.turnLeaseExpiresAt;
        if (extended) next.writeQueue[queuedIndex] = { ...queued, authority };
        const outcome: WorkspaceCommandOutcome = {
          kind: "write_lease_queued",
          invocationId: authority.invocationId,
          enqueueSequence: queued.enqueueSequence,
          queuePosition: queuePosition(next, queued.enqueueSequence),
        };
        return advanced.changed || extended
          ? committedResult(state, next, outcome, commandDigest)
          : noMutationResult(state, outcome, commandDigest, true);
      }

      const latestDispatchAttempt = latestDispatchAttemptForInvocation(
        next,
        authority.invocationId,
      );
      if (
        latestDispatchAttempt !== null &&
        authority.dispatchAttempt !== latestDispatchAttempt + 1
      ) {
        workspaceError(
          "STALE_GENERATION",
          "terminal lease admission requires exactly the next dispatch attempt",
        );
      }
      if (history !== undefined && history.latestLeaseGeneration !== null) {
        // A failed wait replaces the prior lease's history with the newer
        // projection it requested. That projection was never granted and can
        // be retried, but a rollback could reuse an already consumed one.
        const previous = history.latestProjectionGeneration;
        const granted = history.status === "expired" || history.status === "released";
        if (command.projectionGeneration < previous || (granted && command.projectionGeneration === previous)) {
          workspaceError(
            "STALE_GENERATION",
            "lease reacquisition requires a newly materialized projection generation",
          );
        }
      }
      if (
        next.knownLeaseIds.includes(command.requestedLeaseId) ||
        await archivedReservation(next, session.port, archiveKey.leaseId(command.requestedLeaseId))
      ) {
        workspaceError("ALREADY_EXISTS", `lease ID ${command.requestedLeaseId} was already used`);
      }
      if (command.acquireDeadline <= now) {
        workspaceError("FAILED_PRECONDITION", "the lease acquire deadline has elapsed");
      }

      if (
        command.waitPolicy === "fail" &&
        (next.activeWriteLease !== null || next.writeQueue.length > 0)
      ) {
        const holder = next.activeWriteLease;
        const queuedHolder = next.writeQueue[0];
        let outcome: WorkspaceWriteLeaseConflictOutcome;
        if (holder !== null) {
          outcome = {
            kind: "write_lease_conflict",
            holderSessionId: holder.sessionId,
            leaseGeneration: holder.leaseGeneration,
            expiresAt: holder.expiresAt,
          };
        } else {
          if (queuedHolder === undefined) {
            workspaceError("FAILED_PRECONDITION", "FIFO conflict holder disappeared");
          }
          outcome = {
            kind: "write_lease_conflict",
            holderSessionId: queuedHolder.authority.sessionId,
            leaseGeneration: 0,
            expiresAt: queuedHolder.acquireDeadline,
          };
        }
        const receipt: WorkspaceLeaseConflictRecord = {
          invocationId: authority.invocationId,
          requestDigest: authority.requestDigest,
          dispatchAttempt: authority.dispatchAttempt,
          authority,
          requestedLeaseId: command.requestedLeaseId,
          sandboxId: command.sandboxId,
          backend: command.backend,
          projectionGeneration: command.projectionGeneration,
          requestedLeaseTtlMs: command.requestedLeaseTtlMs,
          requestedMaximumHoldMs: command.requestedMaximumHoldMs,
          acquireDeadline: command.acquireDeadline,
          waitPolicy: "fail",
          recordedAt: now,
          outcome,
        };
        next.leaseConflicts.push(receipt);
        return committedResult(state, next, outcome, commandDigest);
      }

      if (next.writeQueue.length >= WORKSPACE_WRITE_QUEUE_LIMIT) {
        workspaceError(
          "RESOURCE_EXHAUSTED",
          `the workspace write queue already holds ${WORKSPACE_WRITE_QUEUE_LIMIT} waiters`,
        );
      }
      const enqueueSequence = next.nextLeaseEnqueueSequence;
      next.nextLeaseEnqueueSequence += 1;
      next.knownLeaseIds.push(command.requestedLeaseId);
      const entry: WorkspaceLeaseQueueEntry = {
        authority,
        requestedLeaseId: command.requestedLeaseId,
        sandboxId: command.sandboxId,
        backend: command.backend,
        projectionGeneration: command.projectionGeneration,
        requestedLeaseTtlMs: command.requestedLeaseTtlMs,
        requestedMaximumHoldMs: command.requestedMaximumHoldMs,
        acquireDeadline: command.acquireDeadline,
        waitPolicy: command.waitPolicy,
        enqueueSequence,
        canceled: false,
      };
      next.writeQueue.push(entry);
      setLeaseHistory(next, {
        invocationId: authority.invocationId,
        requestDigest: authority.requestDigest,
        effectService: authority.effectService,
        effectOperation: authority.effectOperation,
        effectId: authority.effectId,
        latestProjectionGeneration: command.projectionGeneration,
        latestDispatchAttempt: authority.dispatchAttempt,
        latestLeaseGeneration: history?.latestLeaseGeneration ?? null,
        latestEnqueueSequence: enqueueSequence,
        status: "queued",
      });

      if (
        next.activeWriteLease === null &&
        next.writeQueue[0]?.enqueueSequence === enqueueSequence
      ) {
        const queuedHead = next.writeQueue.shift();
        if (queuedHead === undefined) {
          workspaceError("FAILED_PRECONDITION", "new FIFO head disappeared");
        }
        const granted = grantQueueHead(next, queuedHead, now);
        return committedResult(
          state,
          next,
          { kind: "write_lease_acquired", lease: granted },
          commandDigest,
        );
      }

      return committedResult(
        state,
        next,
        {
          kind: "write_lease_queued",
          invocationId: authority.invocationId,
          enqueueSequence,
          queuePosition: queuePosition(next, enqueueSequence),
        },
        commandDigest,
      );
    }

    case "renew_write_lease": {
      const lease = currentLeaseForFence(next, command.leaseFence);
      const authority = validatedAuthority(
        command.authority,
        next,
        "authority",
        now,
        "workspace.write",
        "admission",
      );
      if (!authorityMatchesLease(authority, lease)) {
        workspaceError("STALE_GENERATION", "lease renewal authority is stale");
      }
      if (now >= lease.expiresAt) {
        workspaceError("LEASE_EXPIRED", "the workspace write lease has expired");
      }
      if (command.nextRenewalSequence !== lease.renewalSequence + 1) {
        workspaceError(
          "STALE_GENERATION",
          `nextRenewalSequence must be exactly ${lease.renewalSequence + 1}`,
        );
      }
      const requestedExpiry = checkedAdd(
        now,
        command.requestedLeaseTtlMs,
        "renewed lease expiry",
      );
      const expiresAt = Math.min(
        authority.turnLeaseExpiresAt,
        Math.max(
          lease.expiresAt,
          Math.min(requestedExpiry, lease.maximumHoldDeadline),
        ),
      );
      const renewed: WorkspaceWriteLease = {
        ...lease,
        admissionAuthority: structuredClone(authority),
        expiresAt,
        renewalSequence: command.nextRenewalSequence,
        lastRenewal: {
          renewalSequence: command.nextRenewalSequence,
          requestedLeaseTtlMs: command.requestedLeaseTtlMs,
          expiresAt,
        },
      };
      next.activeWriteLease = renewed;
      next.materializationTickets = next.materializationTickets.map((ticket) => {
        if (ticket.accessMode !== "read_write" || ticket.leaseId !== renewed.leaseId) {
          return ticket;
        }
        const ticketMaximumExpiry = checkedAdd(
          ticket.issuedAt,
          ticket.requestedTicketTtlMs,
          "ticket expiry",
        );
        return {
          ...ticket,
          expiresAt: Math.min(ticketMaximumExpiry, renewed.expiresAt),
          admissionAuthority: structuredClone(authority),
        };
      });
      return committedResult(
        state,
        next,
        {
          kind: "write_lease_renewed",
          leaseId: renewed.leaseId,
          renewalSequence: renewed.renewalSequence,
          expiresAt: renewed.expiresAt,
        },
        commandDigest,
      );
    }

    case "release_write_lease": {
      const lease = currentLeaseForFence(next, command.leaseFence);
      const authority = validatedAuthority(
        command.authority,
        next,
        "authority",
        now,
        "workspace.write",
        "admission",
      );
      if (!authorityMatchesLease(authority, lease)) {
        workspaceError("STALE_GENERATION", "lease release authority is stale");
      }
      setLeaseHistory(next, {
        invocationId: lease.invocationId,
        requestDigest: lease.requestDigest,
        effectService: lease.admissionAuthority.effectService,
        effectOperation: lease.admissionAuthority.effectOperation,
        effectId: lease.effectId,
        latestProjectionGeneration: lease.projectionGeneration,
        latestDispatchAttempt: lease.dispatchAttempt,
        latestLeaseGeneration: lease.leaseGeneration,
        latestEnqueueSequence: lease.enqueueSequence,
        status: "released",
      });
      dropWriteTicketsForLease(next, lease.leaseId);
      next.activeWriteLease = null;
      const advanced = advanceLeaseQueue(next, now);
      return committedResult(
        state,
        next,
        {
          kind: "write_lease_released",
          leaseId: lease.leaseId,
          promotedInvocationId: advanced.promotedInvocationId,
        },
        commandDigest,
      );
    }

    case "cancel_write_lease_request": {
      const invocationId = validatedIdentifier(command.invocationId, "invocationId");
      const requestDigest = parseDigest(command.requestDigest, "requestDigest");
      const authority = validatedAuthority(
        command.authority,
        next,
        "authority",
        now,
        "workspace.write",
        "admission",
      );
      if (
        authority.invocationId !== invocationId ||
        authority.requestDigest !== requestDigest
      ) {
        workspaceError("PERMISSION_DENIED", "cancel authority does not match the queued request");
      }
      const history = next.leaseHistory.find(
        (record) => record.invocationId === invocationId,
      );
      const index = next.writeQueue.findIndex(
        (entry) => entry.authority.invocationId === invocationId,
      );
      if (index === -1) {
        if (history !== undefined && history.requestDigest !== requestDigest) {
          workspaceError(
            "IDEMPOTENCY_CONFLICT",
            `invocationId ${invocationId} was reused with a different request digest`,
          );
        }
        workspaceError("NOT_FOUND", `queued invocation ${invocationId} was not found`);
      }
      const queued = next.writeQueue[index];
      if (queued === undefined) {
        workspaceError("NOT_FOUND", `queued invocation ${invocationId} was not found`);
      }
      if (queued.authority.requestDigest !== requestDigest) {
        workspaceError(
          "IDEMPOTENCY_CONFLICT",
          `invocationId ${invocationId} was reused with a different request digest`,
        );
      }
      // Cancellation validates the current authority the same way an acquire
      // retry refreshes a queued admission: the stable request identity must
      // match and the authorization rotation must be monotonic and non-widening
      // (`authorityCanRefreshQueuedAdmission`). Requiring an exact match against
      // the stored snapshot would strand a waiter whose ingress only issues a
      // newer, non-widening authorization generation — it could refresh its
      // queued admission but never cancel it.
      if (!authorityCanRefreshQueuedAdmission(authority, queued.authority)) {
        workspaceError("STALE_GENERATION", "cancel authority is stale");
      }
      next.writeQueue[index] = { ...queued, canceled: true };
      setLeaseHistory(next, {
        invocationId,
        requestDigest,
        effectService: queued.authority.effectService,
        effectOperation: queued.authority.effectOperation,
        effectId: queued.authority.effectId,
        latestProjectionGeneration: queued.projectionGeneration,
        latestDispatchAttempt: queued.authority.dispatchAttempt,
        latestLeaseGeneration: history?.latestLeaseGeneration ?? null,
        latestEnqueueSequence: queued.enqueueSequence,
        status: "canceled",
      });
      if (next.activeWriteLease === null) {
        advanceLeaseQueue(next, now);
      }
      return committedResult(
        state,
        next,
        {
          kind: "write_lease_request_canceled",
          invocationId,
          enqueueSequence: queued.enqueueSequence,
        },
        commandDigest,
      );
    }

    case "reconcile_write_queue": {
      const advanced = advanceLeaseQueue(next, now);
      const outcome: WorkspaceCommandOutcome = {
        kind: "write_queue_reconciled",
        promotedInvocationId: advanced.promotedInvocationId,
      };
      // Reconcile can reclaim expired tickets and finish an archive batch
      // even if no writer changed its lease or queue position.
      const pending = next.pendingWriteSettlements?.ticketIds.length ?? 0;
      const expiredTickets = next.materializationTickets.some((ticket) =>
        now >= ticket.expiresAt && (ticket.accessMode === "read_only" || pending < WORKSPACE_HOT_RETENTION.unarchivedWriteTickets));
      const canArchive = pending > 0 && session.port !== undefined && session.remaining > 0;
      return advanced.changed || expiredTickets || canArchive
        ? committedResult(state, next, outcome, commandDigest)
        : noMutationResult(state, outcome, commandDigest, false);
    }

    case "prepare_materialization": {
      if (command.accessMode !== "read_only" && command.accessMode !== "read_write") {
        workspaceError("INVALID_ARGUMENT", "accessMode must be read_only or read_write");
      }
      const authority = validatedAuthority(
        command.authority,
        next,
        "authority",
        now,
        command.accessMode === "read_write" ? "workspace.write" : "workspace.read",
        "admission",
      );
      const ticketId = validatedIdentifier(command.ticketId, "ticketId");
      const sandboxId = validatedIdentifier(command.sandboxId, "sandboxId");
      const backend = validatedBackend(command.backend, "backend");
      if (authority.sandboxId !== sandboxId || authority.backend !== backend) {
        workspaceError("PERMISSION_DENIED", "authority sandbox scope does not match the request");
      }
      const requestedRevision = validatedInteger(
        command.requestedRevision,
        "requestedRevision",
        0,
      );
      const projectionGeneration = validatedInteger(
        command.projectionGeneration,
        "projectionGeneration",
        0,
      );
      const ticketTtlMs = validatedInteger(command.ticketTtlMs, "ticketTtlMs", 1);
      const revision = command.accessMode === "read_only"
        ? await retainedReadSnapshot(next, session.port, requestedRevision, now)
        : hotRevision(next, requestedRevision);
      if (revision === undefined) {
        if (requestedRevision <= next.revision) {
          // An unpinned revision outside the window may already be collected.
          workspaceError(
            "FAILED_PRECONDITION",
            `workspace revision ${requestedRevision} is outside the retained snapshot window`,
          );
        }
        workspaceError("NOT_FOUND", `workspace revision ${requestedRevision} was not found`);
      }
      let lease: WorkspaceWriteLease | null = null;
      if (command.accessMode === "read_only") {
        if (command.leaseFence !== null) {
          workspaceError("INVALID_ARGUMENT", "read-only materialization cannot carry a lease");
        }
        if (requestedRevision <= next.revision - WORKSPACE_HOT_RETENTION.pinnedRevisions) {
          // Such a ticket would be revoked by this very mutation.
          workspaceError(
            "FAILED_PRECONDITION",
            `workspace revision ${requestedRevision} is too old to pin with a read-only ticket`,
          );
        }
        const liveReadOnly = next.materializationTickets.filter(
          (ticket) => ticket.accessMode === "read_only" && now < ticket.expiresAt,
        ).length;
        if (liveReadOnly >= WORKSPACE_HOT_RETENTION.liveReadOnlyTickets) {
          workspaceError(
            "RESOURCE_EXHAUSTED",
            "the workspace has the maximum number of live read-only materialization tickets",
          );
        }
      } else if (command.accessMode === "read_write") {
        if (command.leaseFence === null) {
          workspaceError("FAILED_PRECONDITION", "write materialization requires a lease fence");
        }
        lease = currentLeaseForFence(next, command.leaseFence);
        if (now >= lease.expiresAt) {
          workspaceError("LEASE_EXPIRED", "the workspace write lease has expired");
        }
        if (!authorityMatchesLease(authority, lease)) {
          workspaceError("STALE_GENERATION", "materialization authority is stale");
        }
        if (
          lease.sandboxId !== sandboxId ||
          lease.backend !== backend ||
          lease.projectionGeneration !== projectionGeneration
        ) {
          workspaceError("STALE_GENERATION", "materialization projection is stale");
        }
        if (requestedRevision !== lease.baseRevision) {
          workspaceError("CONFLICT", "materialization revision does not match the lease base");
        }
        const writes = next.materializationTickets.filter((ticket) => ticket.accessMode === "read_write");
        if (writes.filter((ticket) => now < ticket.expiresAt).length >= WORKSPACE_HOT_RETENTION.liveWriteTickets ||
          writes.length + (next.pendingWriteSettlements?.ticketIds.length ?? 0) >= WORKSPACE_HOT_RETENTION.unarchivedWriteTickets) {
          workspaceError("RESOURCE_EXHAUSTED", "the lease has reached its write materialization ticket limit");
        }
      }
      if (next.knownMaterializationTicketIds.includes(ticketId)) {
        workspaceError("ALREADY_EXISTS", `materialization ticket ${ticketId} was already used`);
      }
      const requestedExpiry = checkedAdd(now, ticketTtlMs, "ticket expiry");
      const expiresAt = Math.min(
        requestedExpiry,
        authority.turnLeaseExpiresAt,
        lease?.expiresAt ?? Number.MAX_SAFE_INTEGER,
      );
      if (expiresAt <= now) {
        workspaceError("LEASE_EXPIRED", "materialization ticket has no valid lifetime");
      }
      const ticket: WorkspaceMaterializationTicket = {
        ticketId,
        accessMode: command.accessMode,
        workspaceId: next.workspaceId,
        tenantId: authority.tenantId,
        userId: authority.userId,
        invocationId: authority.invocationId,
        requestDigest: authority.requestDigest,
        effectId: authority.effectId,
        sessionId: authority.sessionId,
        turnId: authority.turnId,
        sandboxId,
        backend,
        revision: requestedRevision,
        rootDigest: revision.rootDigest,
        leaseId: lease?.leaseId ?? null,
        leaseGeneration: lease?.leaseGeneration ?? null,
        dispatchAttempt: authority.dispatchAttempt,
        turnLeaseGeneration: authority.turnLeaseGeneration,
        placementGeneration: authority.placementGeneration,
        sandboxGeneration: authority.sandboxGeneration,
        projectionGeneration,
        authorizationGeneration: authority.authorizationGeneration,
        issuedAt: now,
        expiresAt,
        requestedTicketTtlMs: ticketTtlMs,
        admissionAuthority: authority,
      };
      next.knownMaterializationTicketIds.push(ticketId);
      next.materializationTickets.push(ticket);
      return committedResult(
        state,
        next,
        { kind: "materialization_prepared", ticket },
        commandDigest,
      );
    }

    case "commit_workspace": {
      const lease = currentLeaseForFence(next, command.leaseFence);
      const authority = validatedAuthority(
        command.authority,
        next,
        "authority",
        now,
        null,
        "settlement",
      );
      if (!authorityCanSettleLease(authority, lease)) {
        workspaceError("STALE_GENERATION", "workspace settlement authority is stale");
      }
      if (now >= lease.expiresAt) {
        workspaceError("LEASE_EXPIRED", "the workspace write lease has expired");
      }
      const ticketId = validatedIdentifier(
        command.materializationTicketId,
        "materializationTicketId",
      );
      const ticket = next.materializationTickets.find(
        (candidate) => candidate.ticketId === ticketId,
      );
      if (ticket === undefined) {
        if (!next.pendingWriteSettlements?.ticketIds.includes(ticketId) &&
          await archivedTicket(next, session.port, ticketId) !== "settleable") {
          workspaceError("NOT_FOUND", `materialization ticket ${ticketId} was not found`);
        }
      } else {
        if (ticket.accessMode !== "read_write") {
          workspaceError("FAILED_PRECONDITION", "a read-only materialization cannot commit");
        }
        if (!writeTicketMatchesLease(ticket, lease)) {
          workspaceError("STALE_GENERATION", "materialization ticket is stale");
        }
      }
      const baseRevision = validatedInteger(command.baseRevision, "baseRevision", 0);
      if (
        baseRevision !== next.revision ||
        baseRevision !== lease.baseRevision ||
        (ticket !== undefined && baseRevision !== ticket.revision)
      ) {
        workspaceError("CONFLICT", "workspace base revision is stale");
      }
      const workspaceCommitId = validatedIdentifier(
        command.workspaceCommitId,
        "workspaceCommitId",
      );
      if (
        next.revisions.some((revision) => revision.workspaceCommitId === workspaceCommitId) ||
        await archivedReservation(next, session.port, archiveKey.commitId(workspaceCommitId))
      ) {
        workspaceError("ALREADY_EXISTS", `workspaceCommitId ${workspaceCommitId} was reused`);
      }
      const rootDigest = parseDigest(
        command.postExecutionRootDigest,
        "postExecutionRootDigest",
      );
      const referencedObjectDigests = validatedReferencedObjectDigests(
        command.referencedObjectDigests,
        rootDigest,
      );
      const protectionProofs = validatedProtectionProofs(
        command.protectionProofs,
        next,
        referencedObjectDigests,
      );
      const permitIds = assertSortedProtectionPermitIds(
        protectionProofs.map((proof) => proof.permitId),
      );
      const revisionNumber = next.revision + 1;
      const result = {
        workspaceCommitId,
        revision: revisionNumber,
        rootDigest,
      } as const;
      const revision: WorkspaceRevision = {
        revision: revisionNumber,
        parentRevision: baseRevision,
        rootDigest,
        workspaceCommitId,
        invocationId: lease.invocationId,
        requestDigest: lease.requestDigest,
        referencedObjectDigests: [...referencedObjectDigests],
        pendingProtectionPermitIds: [...permitIds],
        committedAt: now,
      };
      const ledger: WorkspaceInvocationRecord = {
        invocationId: lease.invocationId,
        requestDigest: lease.requestDigest,
        baseRevision,
        status: "committed",
        result: structuredClone(result),
        referencedObjectDigests: [...referencedObjectDigests],
        pendingProtectionPermitIds: [...permitIds],
        protectionProofs: structuredClone(protectionProofs),
        materializationTicketId: ticketId,
        leaseFence: structuredClone(command.leaseFence),
        commitAuthority: structuredClone(authority),
      };

      // The closure is stored with the revision, so one commit is bounded to a
      // share of the hot window that the size-aware retention can always keep.
      const weight = revisionWeight(revision, ledger);
      if (
        weight.items > WORKSPACE_HOT_RETENTION.revisionItems / 2 ||
        weight.bytes > WORKSPACE_HOT_RETENTION.revisionBytes / 2
      ) {
        workspaceError(
          "RESOURCE_EXHAUSTED",
          "the root closure and its protection proofs exceed the per-revision hot record limit",
        );
      }

      next.revision = revisionNumber;
      next.rootDigest = rootDigest;
      next.revisions.push(revision);
      next.invocationLedger.push(ledger);
      dropWriteTicketsForLease(next, lease.leaseId);
      setLeaseHistory(next, {
        invocationId: lease.invocationId,
        requestDigest: lease.requestDigest,
        effectService: lease.admissionAuthority.effectService,
        effectOperation: lease.admissionAuthority.effectOperation,
        effectId: lease.effectId,
        latestProjectionGeneration: lease.projectionGeneration,
        latestDispatchAttempt: lease.dispatchAttempt,
        latestLeaseGeneration: lease.leaseGeneration,
        latestEnqueueSequence: lease.enqueueSequence,
        status: "committed",
      });
      next.activeWriteLease = null;
      advanceLeaseQueue(next, now);
      return committedResult(
        state,
        next,
        { kind: "workspace_committed", result },
        commandDigest,
      );
    }
  }
}
