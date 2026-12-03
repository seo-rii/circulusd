import {
  ProtocolValidationError,
  digestStructuredValue,
  encodeCanonicalCbor,
  externalizeAgentCheckpoint,
  isCanonicalText,
  normalizeProtocolValue,
  parseAgentCheckpoint,
  parseAgentError,
  parseDigest,
  parseDispatchPermitClaims,
  parseEffectClaim,
  parseEngineStepResult,
  parseExternalizedAgentCheckpoint,
  validateAgentCheckpoint,
  type AgentCheckpoint,
  type Digest,
  type EffectIntent,
  type EngineKind,
  type ExternalizedAgentCheckpoint,
  type NormalizedValue,
} from "@circulusd/protocol-types";

import { sessionError } from "./errors.ts";
import { sessionPayloadItems, storeSessionPayload, validateSessionPayloadRef } from "./payload.ts";
import {
  SESSION_CHECKPOINT_DIGEST_DOMAIN,
  SESSION_CHECKPOINT_DIGEST_SCHEMA_VERSION,
  SESSION_COMMAND_MAX_ENCODED_BYTES,
  SESSION_COMMAND_SCHEMA_VERSION,
  SESSION_EFFECT_REQUEST_DIGEST_DOMAIN,
  SESSION_EFFECT_REQUEST_DIGEST_SCHEMA_VERSION,
  SESSION_PUBLIC_EVENT_REPLAY_MAX_EVENTS,
  SESSION_STATE_SCHEMA_VERSION,
  SESSION_STATE_MAX_ENCODED_BYTES,
  SESSION_STATE_MAX_ENCODED_ITEMS,
  SESSION_CAPACITY_RESERVE_UNIT_BYTES,
  SESSION_CAPACITY_RESERVE_UNIT_ITEMS,
  SESSION_ACTIVE_TURN_PROGRESS_RESERVE_UNITS,
  SESSION_DISPATCH_START_GRACE_MS,
  SESSION_TURN_INPUT_DIGEST_DOMAIN,
  SESSION_TURN_INPUT_DIGEST_SCHEMA_VERSION,
  SESSION_VALUE_MAX_ENCODED_BYTES,
  type ApplySessionCommandResult,
  type SessionApplyContext,
  type SessionArchiveDelta,
  type CommandReceipt,
  type SessionTurnIdentity,
  type SessionInvocationIdentity,
  SESSION_HISTORY_MAX_RECORDS,
  type CreateSessionStateInput,
  type EffectSettlement,
  type SessionAggregateState,
  type SessionCommand,
  type StoredSessionCommandOutcome,
  type StoredEffectSettlement,
  type StoredSessionCheckpoint,
  type StoredSessionInput,
  type SessionEffect,
  type SessionPublicEvent,
  type SessionPublicEventReplay,
  type TurnAdmissionReceipt,
} from "./types.ts";
import { compactSessionHistory, validatePublicAdmissionAuthority } from "./history.ts";
import { applySessionBrokerCommand, assertSessionBrokerState, reconcileSessionBrokerState, sessionBrokerBlobReferences } from "./broker.ts";
import type { SessionBrokerCoreApply } from "./broker.ts";
import type { SessionAggregateErrorCode } from "./errors.ts";

const textEncoder = new TextEncoder();

type SessionPublicEventInput<Event = SessionPublicEvent> =
  Event extends SessionPublicEvent ? Omit<Event, "sequence"> : never;

const LEGACY_SESSION_STATE_V1_FIELDS = [
  "schemaVersion",
  "sessionId",
  "tenantId",
  "userId",
  "workspaceId",
  "runtimeRevisionDigest",
  "runtimePointer",
  "policySnapshotDigest",
  "emergencyOverlayDigest",
  "engineKind",
  "adapterAbiVersion",
  "checkpointSchemaVersion",
  "status",
  "eventSequence",
  "nextTurnSequence",
  "activeTurn",
  "queuedTurns",
  "terminalTurns",
  "knownTurnIds",
  "latestSettledTurn",
  "effects",
  "placementGeneration",
  "sandboxGeneration",
  "authorizationGeneration",
  "commandReceipts",
] as const;

const LEGACY_SESSION_STATE_V2_FIELDS = [
  ...LEGACY_SESSION_STATE_V1_FIELDS,
  "publicEventSequence",
  "publicEvents",
  "turnAdmissionReceipts",
] as const;

const SESSION_STATE_FIELDS = LEGACY_SESSION_STATE_V2_FIELDS;

function validatedPlainObject(
  value: unknown,
  field: string,
  errorCode: SessionAggregateErrorCode,
): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    sessionError(errorCode, `${field} must be a plain object`);
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    sessionError(errorCode, `${field} must be a plain object`);
  }
  return value as Record<string, unknown>;
}

function validatedExactFields(
  value: unknown,
  requiredFields: readonly string[],
  optionalFields: readonly string[],
  field: string,
  errorCode: SessionAggregateErrorCode,
): Record<string, unknown> {
  const record = validatedPlainObject(value, field, errorCode);
  for (const key of Reflect.ownKeys(record)) {
    if (
      typeof key !== "string" ||
      (!requiredFields.includes(key) && !optionalFields.includes(key))
    ) {
      sessionError(errorCode, `${field} has unknown field ${String(key)}`);
    }
    const descriptor = Object.getOwnPropertyDescriptor(record, key);
    if (
      descriptor === undefined ||
      !descriptor.enumerable ||
      !("value" in descriptor)
    ) {
      sessionError(errorCode, `${field}.${key} must be an enumerable data property`);
    }
  }
  for (const requiredField of requiredFields) {
    if (!Object.prototype.hasOwnProperty.call(record, requiredField)) {
      sessionError(errorCode, `${field} is missing field ${requiredField}`);
    }
  }
  return record;
}

function validatedNormalizedValue(
  value: unknown,
  field: string,
  maxBytes: number,
  requireCanonical: boolean,
  errorCode: SessionAggregateErrorCode,
  maxItems?: number,
): NormalizedValue {
  try {
    const normalized = normalizeProtocolValue(value, maxItems === undefined ? {} : { maxItems });
    if (requireCanonical) {
      const pending: unknown[] = [value];
      while (pending.length > 0) {
        const current = pending.pop();
        if (typeof current === "string") {
          if (!isCanonicalText(current)) {
            sessionError(errorCode, `${field} must contain only NFC-normalized strings`);
          }
          continue;
        }
        if (
          current === null ||
          typeof current !== "object" ||
          current instanceof Uint8Array
        ) {
          continue;
        }
        if (Array.isArray(current)) {
          pending.push(...current);
          continue;
        }
        for (const key of Object.keys(current)) {
          if (!isCanonicalText(key)) {
            sessionError(errorCode, `${field} must contain only NFC-normalized field names`);
          }
          pending.push((current as Record<string, unknown>)[key]);
        }
      }
    }
    encodeCanonicalCbor(normalized, { maxBytes });
    return normalized;
  } catch (error) {
    if (error instanceof ProtocolValidationError) {
      sessionError(errorCode, `${field} is not a bounded protocol value: ${error.message}`);
    }
    throw error;
  }
}

/**
 * Whether trusted time has passed a claimed attempt's permit deadline plus the
 * start grace, after which no provider start can still follow that claim and
 * recovery may close the attempt as unknown. False for an unclaimed attempt.
 */
export function dispatchStartGraceElapsed(effect: SessionEffect, transactionTime: number): boolean {
  const start = effect.lastDispatch?.start;
  return start !== null && start !== undefined && transactionTime >= start.deadline + SESSION_DISPATCH_START_GRACE_MS;
}

// Charge the final durable state plus all outstanding completion/recovery work
// against byte and item limits before accepting any forward growth.
function sessionCapacity(state: SessionAggregateState) {
  const normalized = normalizeProtocolValue(state);
  // Each unit exceeds the bounded identifiers, payload refs, receipt and public
  // event produced by one terminal/recovery transition. Its reservation is spent
  // as that transition advances, so abort/claim/settlement can still commit when
  // ordinary forward growth has reached the admission boundary.
  let units = state.queuedTurns.reduce((total, turn) => total + (turn.cancelReason === undefined ? 2 : 1), 0);
  if (state.activeTurn !== null) units += state.activeTurn.abortRequested ? 1 : 2;
  for (const effect of state.effects) {
    if (effect.phase === "prepared") units += 4;
    else if (effect.phase === "dispatched") units += effect.lastDispatch?.start === null ? 3 : 2;
    else if (effect.phase === "externally_committed") units += 1;
    else if (effect.phase === "blocked") units += 2;
  }
  if (state.broker?.engineGrant !== null && state.broker?.engineGrant !== undefined) units += 1;
  if (state.broker?.preparation?.retry === true) units += 1;
  return {
    units,
    bytes: encodeCanonicalCbor(normalized, { maxBytes: SESSION_STATE_MAX_ENCODED_BYTES }).byteLength +
      units * SESSION_CAPACITY_RESERVE_UNIT_BYTES,
    items: sessionPayloadItems(normalized) + units * SESSION_CAPACITY_RESERVE_UNIT_ITEMS,
  };
}

export function assertSessionCapacity(previous: SessionAggregateState, next: SessionAggregateState, extraUnits = 0): void {
  const candidate = sessionCapacity(next);
  if (candidate.bytes + extraUnits * SESSION_CAPACITY_RESERVE_UNIT_BYTES <= SESSION_STATE_MAX_ENCODED_BYTES &&
    candidate.items + extraUnits * SESSION_CAPACITY_RESERVE_UNIT_ITEMS <= SESSION_STATE_MAX_ENCODED_ITEMS) return;
  if (extraUnits > 0) {
    sessionError("FAILED_PRECONDITION", "a queued turn would take the capacity the active turn needs to progress");
  }
  const before = sessionCapacity(previous);
  // Old deployments did not reserve every pending completion. Permit draining an
  // already overcommitted legacy state, but never add new work to that deficit.
  if (candidate.units < before.units && candidate.bytes <= before.bytes && candidate.items <= before.items) return;
  sessionError(
    "FAILED_PRECONDITION",
    `completion/recovery capacity reservation exceeds the durable limit: ${candidate.bytes} bytes, ${candidate.items} items`,
  );
}

function assertStoredPayload(
  value: object,
  inlineField: string,
  refField: string,
  field: string,
  errorCode: SessionAggregateErrorCode = "FAILED_PRECONDITION",
): void {
  const record = value as Record<string, unknown>;
  const inline = Object.hasOwn(record, inlineField);
  const reference = Object.hasOwn(record, refField);
  if (inline === reference) sessionError(errorCode, `${field} requires exactly one of ${inlineField} or ${refField}`);
  if (reference) validateSessionPayloadRef(record[refField], `${field}.${refField}`);
  else validatedNormalizedValue(record[inlineField], `${field}.${inlineField}`, SESSION_VALUE_MAX_ENCODED_BYTES, true, errorCode);
}

function storedInput(turn: StoredSessionInput): StoredSessionInput {
  return turn.inputRef === undefined
    ? { input: structuredClone(turn.input) }
    : { inputRef: structuredClone(turn.inputRef) };
}

function parseStoredCheckpoint(value: StoredSessionCheckpoint): StoredSessionCheckpoint {
  return value !== null && typeof value === "object" && "payloadBytes" in value
    ? parseAgentCheckpoint(value) : parseExternalizedAgentCheckpoint(value);
}

function validatedIdentifier(value: unknown, field: string): string {
  let normalized;
  try {
    normalized = normalizeProtocolValue(value);
  } catch (error) {
    if (error instanceof ProtocolValidationError) {
      sessionError("INVALID_ARGUMENT", `${field}: ${error.message}`);
    }
    throw error;
  }
  if (typeof normalized !== "string" || normalized.length === 0) {
    sessionError("INVALID_ARGUMENT", `${field} must be a non-empty string`);
  }
  if (normalized !== value) {
    sessionError("INVALID_ARGUMENT", `${field} must be NFC-normalized`);
  }
  if (textEncoder.encode(normalized).byteLength > 256 || /\p{Cc}/u.test(normalized)) {
    sessionError("INVALID_ARGUMENT", `${field} is not a valid protocol identifier`);
  }
  return normalized;
}

function validatedInteger(value: unknown, field: string, minimum: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum) {
    sessionError(
      "INVALID_ARGUMENT",
      `${field} must be a safe integer greater than or equal to ${minimum}`,
    );
  }
  return value;
}

function validatedEngineKind(value: unknown, field: string): EngineKind {
  if (value !== "low-level" && value !== "agent-harness") {
    sessionError("INVALID_ARGUMENT", `${field} must be low-level or agent-harness`);
  }
  return value;
}

function checkpointMatchesSession(
  state: SessionAggregateState,
  checkpoint: AgentCheckpoint | ExternalizedAgentCheckpoint,
  turnId: string,
  requireActiveRuntime = true,
): void {
  if (checkpoint.sessionId !== state.sessionId) {
    sessionError("FAILED_PRECONDITION", "checkpoint sessionId does not match the session");
  }
  if (checkpoint.turnId !== turnId) {
    sessionError("FAILED_PRECONDITION", "checkpoint turnId does not match the active turn");
  }
  if (
    requireActiveRuntime &&
    checkpoint.runtimeRevisionDigest !== state.runtimeRevisionDigest
  ) {
    sessionError(
      "FAILED_PRECONDITION",
      "checkpoint runtimeRevisionDigest does not match the active runtime",
    );
  }
  if (checkpoint.engineKind !== state.engineKind) {
    sessionError("FAILED_PRECONDITION", "checkpoint engineKind does not match the session");
  }
  if (checkpoint.adapterAbiVersion !== state.adapterAbiVersion) {
    sessionError(
      "FAILED_PRECONDITION",
      "checkpoint adapterAbiVersion does not match the active adapter",
    );
  }
  if (checkpoint.checkpointSchemaVersion !== state.checkpointSchemaVersion) {
    sessionError(
      "FAILED_PRECONDITION",
      "checkpointSchemaVersion does not match the active adapter schema",
    );
  }
}

function effectById(state: SessionAggregateState, effectId: string): SessionEffect | undefined {
  return state.effects.find((effect) => effect.effectId === effectId);
}

function assertEffectSettlement(
  value: unknown,
  field: string,
  errorCode: SessionAggregateErrorCode,
): void {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    sessionError(errorCode, `${field} must be a plain object`);
  }
  const kind = (value as { readonly kind?: unknown }).kind;
  switch (kind) {
    case "success": {
      const settlement = validatedExactFields(
        value,
        ["kind"],
        ["result", "resultPayloadRef"],
        field,
        errorCode,
      );
      assertStoredPayload(settlement, "result", "resultPayloadRef", field, errorCode);
      break;
    }
    case "error": {
      const settlement = validatedExactFields(
        value,
        ["kind", "code", "message", "retryable"],
        [],
        field,
        errorCode,
      );
      validatedIdentifier(settlement.code, `${field}.code`);
      parseAgentError({ code: settlement.code, message: settlement.message, retryable: settlement.retryable });
      if (typeof settlement.retryable !== "boolean") {
        sessionError(errorCode, `${field}.retryable must be a boolean`);
      }
      break;
    }
    case "interrupted_unknown":
    case "abandoned": {
      const settlement = validatedExactFields(
        value,
        ["kind", "reason"],
        [],
        field,
        errorCode,
      );
      validatedIdentifier(settlement.reason, `${field}.reason`);
      break;
    }
    default:
      sessionError(errorCode, `${field} has an unknown settlement kind`);
  }
}

function assertSessionCommandOutcome(
  value: unknown,
  field: string,
  errorCode: SessionAggregateErrorCode,
): void {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    sessionError(errorCode, `${field} must be a plain object`);
  }
  const kind = (value as { readonly kind?: unknown }).kind;
  switch (kind) {
    case "broker_boundary": {
      const outcome = validatedExactFields(value, ["kind", "operation", "effectId"], [], field, errorCode);
      validatedIdentifier(outcome.effectId, `${field}.effectId`);
      if (!["retry", "block", "recovery_settlement"].includes(outcome.operation as string)) sessionError(errorCode, "unknown broker boundary");
      break;
    }
    case "turn_enqueued": {
      const outcome = validatedExactFields(
        value,
        ["kind", "turnId", "turnSequence", "activated"],
        [],
        field,
        errorCode,
      );
      validatedIdentifier(outcome.turnId, `${field}.turnId`);
      validatedInteger(outcome.turnSequence, `${field}.turnSequence`, 0);
      if (typeof outcome.activated !== "boolean") {
        sessionError(errorCode, `${field}.activated must be a boolean`);
      }
      break;
    }
    case "engine_step_committed": {
      const outcome = validatedExactFields(
        value,
        [
          "kind",
          "turnId",
          "boundaryKind",
          "checkpointSequence",
          "consumedEffectId",
          "preparedEffectId",
          "status",
        ],
        [],
        field,
        errorCode,
      );
      validatedIdentifier(outcome.turnId, `${field}.turnId`);
      validatedInteger(outcome.checkpointSequence, `${field}.checkpointSequence`, 1);
      if (
        outcome.boundaryKind !== "checkpoint" &&
        outcome.boundaryKind !== "effect_request" &&
        outcome.boundaryKind !== "turn_complete" &&
        outcome.boundaryKind !== "turn_error"
      ) {
        sessionError(errorCode, `${field}.boundaryKind is unknown`);
      }
      const expectedStatus =
        outcome.boundaryKind === "turn_complete"
          ? "completed"
          : outcome.boundaryKind === "turn_error"
            ? "failed"
            : "active";
      if (outcome.status !== expectedStatus) {
        sessionError(errorCode, `${field}.status disagrees with boundaryKind`);
      }
      if (outcome.consumedEffectId !== null) {
        validatedIdentifier(outcome.consumedEffectId, `${field}.consumedEffectId`);
      }
      if (outcome.preparedEffectId !== null) {
        validatedIdentifier(outcome.preparedEffectId, `${field}.preparedEffectId`);
      }
      if (
        (outcome.boundaryKind === "effect_request") !==
        (outcome.preparedEffectId !== null)
      ) {
        sessionError(errorCode, `${field}.preparedEffectId disagrees with boundaryKind`);
      }
      break;
    }
    case "effect_dispatched": {
      const outcome = validatedExactFields(
        value,
        ["kind", "effectId", "dispatchPermitClaims"],
        [],
        field,
        errorCode,
      );
      const effectId = validatedIdentifier(outcome.effectId, `${field}.effectId`);
      const claims = parseDispatchPermitClaims(outcome.dispatchPermitClaims);
      if (claims.effectId !== effectId) {
        sessionError(errorCode, `${field}.dispatchPermitClaims names another effect`);
      }
      break;
    }
    case "dispatch_start_claimed": {
      const outcome = validatedExactFields(
        value,
        ["kind", "effectId", "fresh", "startPermit"],
        [],
        field,
        errorCode,
      );
      const effectId = validatedIdentifier(outcome.effectId, `${field}.effectId`);
      if (outcome.fresh !== true) {
        sessionError(errorCode, `${field}.fresh must identify the original durable claim`);
      }
      const permit = validatedExactFields(
        outcome.startPermit,
        [
          "dispatchPermitClaims",
          "providerRequestId",
          "commandDigest",
          "claimedEventSequence",
        ],
        [],
        `${field}.startPermit`,
        errorCode,
      );
      const dispatch = parseDispatchPermitClaims(permit.dispatchPermitClaims);
      if (dispatch.effectId !== effectId) {
        sessionError(errorCode, `${field}.startPermit names another effect`);
      }
      if (permit.providerRequestId !== null) {
        validatedIdentifier(
          permit.providerRequestId,
          `${field}.startPermit.providerRequestId`,
        );
      }
      const commandDigest = parseDigest(
        permit.commandDigest,
        `${field}.startPermit.commandDigest`,
      );
      if (commandDigest === `sha256:${"0".repeat(64)}`) {
        sessionError(errorCode, `${field}.startPermit.commandDigest must not be zero`);
      }
      validatedInteger(
        permit.claimedEventSequence,
        `${field}.startPermit.claimedEventSequence`,
        1,
      );
      break;
    }
    case "external_commit_recorded": {
      const outcome = validatedExactFields(
        value,
        ["kind", "effectId", "externalCommitId"],
        [],
        field,
        errorCode,
      );
      validatedIdentifier(outcome.effectId, `${field}.effectId`);
      validatedIdentifier(outcome.externalCommitId, `${field}.externalCommitId`);
      break;
    }
    case "effect_settled": {
      const outcome = validatedExactFields(
        value,
        ["kind", "effectId", "settlement"],
        [],
        field,
        errorCode,
      );
      validatedIdentifier(outcome.effectId, `${field}.effectId`);
      assertEffectSettlement(outcome.settlement, `${field}.settlement`, errorCode);
      break;
    }
    case "effect_recovered": {
      const outcome = validatedExactFields(
        value,
        ["kind", "effectId", "action"],
        ["dispatchPermitClaims"],
        field,
        errorCode,
      );
      const effectId = validatedIdentifier(outcome.effectId, `${field}.effectId`);
      if (
        outcome.action !== "retry" &&
        outcome.action !== "interrupted" &&
        outcome.action !== "blocked"
      ) {
        sessionError(errorCode, `${field}.action is unknown`);
      }
      const hasClaims = Object.prototype.hasOwnProperty.call(
        outcome,
        "dispatchPermitClaims",
      );
      if ((outcome.action === "retry") !== hasClaims) {
        sessionError(errorCode, `${field}.dispatchPermitClaims disagrees with action`);
      }
      if (hasClaims) {
        const claims = parseDispatchPermitClaims(outcome.dispatchPermitClaims);
        if (claims.effectId !== effectId) {
          sessionError(errorCode, `${field}.dispatchPermitClaims names another effect`);
        }
      }
      break;
    }
    case "confirmation_resolved": {
      const outcome = validatedExactFields(
        value,
        ["kind", "effectId", "decision"],
        ["dispatchPermitClaims"],
        field,
        errorCode,
      );
      const effectId = validatedIdentifier(outcome.effectId, `${field}.effectId`);
      if (outcome.decision !== "retry" && outcome.decision !== "abandon") {
        sessionError(errorCode, `${field}.decision is unknown`);
      }
      const hasClaims = Object.prototype.hasOwnProperty.call(
        outcome,
        "dispatchPermitClaims",
      );
      if ((outcome.decision === "retry") !== hasClaims) {
        sessionError(errorCode, `${field}.dispatchPermitClaims disagrees with decision`);
      }
      if (hasClaims) {
        const claims = parseDispatchPermitClaims(outcome.dispatchPermitClaims);
        if (claims.effectId !== effectId) {
          sessionError(errorCode, `${field}.dispatchPermitClaims names another effect`);
        }
      }
      break;
    }
    case "abort_requested": {
      const outcome = validatedExactFields(
        value,
        ["kind", "turnId", "status"],
        [],
        field,
        errorCode,
      );
      validatedIdentifier(outcome.turnId, `${field}.turnId`);
      if (
        outcome.status !== "active" &&
        outcome.status !== "needs_confirmation" &&
        outcome.status !== "aborted"
      ) {
        sessionError(errorCode, `${field}.status is unknown`);
      }
      break;
    }
    case "queued_turn_cancelled": {
      const outcome = validatedExactFields(value, ["kind", "turnId"], [], field, errorCode);
      validatedIdentifier(outcome.turnId, `${field}.turnId`);
      break;
    }
    case "abort_finalized": {
      const outcome = validatedExactFields(
        value,
        ["kind", "turnId", "status"],
        [],
        field,
        errorCode,
      );
      validatedIdentifier(outcome.turnId, `${field}.turnId`);
      if (outcome.status !== "aborted") {
        sessionError(errorCode, `${field}.status must be aborted`);
      }
      break;
    }
    case "turn_lease_rotated": {
      const outcome = validatedExactFields(
        value,
        ["kind", "turnId", "turnLeaseGeneration", "leaseExpiresAt"],
        [],
        field,
        errorCode,
      );
      validatedIdentifier(outcome.turnId, `${field}.turnId`);
      validatedInteger(outcome.turnLeaseGeneration, `${field}.turnLeaseGeneration`, 1);
      validatedInteger(outcome.leaseExpiresAt, `${field}.leaseExpiresAt`, 1);
      break;
    }
    case "generations_rotated": {
      const outcome = validatedExactFields(
        value,
        [
          "kind",
          "placementGeneration",
          "sandboxGeneration",
          "authorizationGeneration",
          "emergencyOverlayDigest",
        ],
        [],
        field,
        errorCode,
      );
      validatedInteger(outcome.placementGeneration, `${field}.placementGeneration`, 0);
      validatedInteger(outcome.sandboxGeneration, `${field}.sandboxGeneration`, 0);
      validatedInteger(
        outcome.authorizationGeneration,
        `${field}.authorizationGeneration`,
        0,
      );
      parseDigest(outcome.emergencyOverlayDigest, `${field}.emergencyOverlayDigest`);
      break;
    }
    case "runtime_revision_staged": {
      const outcome = validatedExactFields(
        value,
        ["kind", "activeRevision", "candidateRevision", "switchGeneration"],
        [],
        field,
        errorCode,
      );
      const activeRevision = parseDigest(
        outcome.activeRevision,
        `${field}.activeRevision`,
      );
      const candidateRevision = parseDigest(
        outcome.candidateRevision,
        `${field}.candidateRevision`,
      );
      if (candidateRevision === activeRevision) {
        sessionError(errorCode, `${field} aliases active and candidate revisions`);
      }
      validatedInteger(outcome.switchGeneration, `${field}.switchGeneration`, 1);
      break;
    }
    case "runtime_candidate_discarded": {
      const outcome = validatedExactFields(
        value,
        [
          "kind",
          "activeRevision",
          "candidateRevision",
          "switchGeneration",
          "failureReceiptDigest",
        ],
        [],
        field,
        errorCode,
      );
      const activeRevision = parseDigest(
        outcome.activeRevision,
        `${field}.activeRevision`,
      );
      const candidateRevision = parseDigest(
        outcome.candidateRevision,
        `${field}.candidateRevision`,
      );
      if (candidateRevision === activeRevision) {
        sessionError(errorCode, `${field} aliases active and candidate revisions`);
      }
      validatedInteger(outcome.switchGeneration, `${field}.switchGeneration`, 1);
      parseDigest(outcome.failureReceiptDigest, `${field}.failureReceiptDigest`);
      break;
    }
    case "runtime_revision_activated": {
      const outcome = validatedExactFields(
        value,
        [
          "kind",
          "activeRevision",
          "previousRevision",
          "switchGeneration",
          "healthReceiptDigest",
          "migrationReceiptDigest",
        ],
        [],
        field,
        errorCode,
      );
      const activeRevision = parseDigest(
        outcome.activeRevision,
        `${field}.activeRevision`,
      );
      const previousRevision = parseDigest(
        outcome.previousRevision,
        `${field}.previousRevision`,
      );
      if (previousRevision === activeRevision) {
        sessionError(errorCode, `${field} aliases active and previous revisions`);
      }
      validatedInteger(outcome.switchGeneration, `${field}.switchGeneration`, 2);
      parseDigest(outcome.healthReceiptDigest, `${field}.healthReceiptDigest`);
      parseDigest(outcome.migrationReceiptDigest, `${field}.migrationReceiptDigest`);
      break;
    }
    case "runtime_revision_rolled_back": {
      const outcome = validatedExactFields(
        value,
        [
          "kind",
          "activeRevision",
          "previousRevision",
          "switchGeneration",
          "failureReceiptDigest",
        ],
        [],
        field,
        errorCode,
      );
      const activeRevision = parseDigest(
        outcome.activeRevision,
        `${field}.activeRevision`,
      );
      const previousRevision = parseDigest(
        outcome.previousRevision,
        `${field}.previousRevision`,
      );
      if (previousRevision === activeRevision) {
        sessionError(errorCode, `${field} aliases active and previous revisions`);
      }
      validatedInteger(outcome.switchGeneration, `${field}.switchGeneration`, 2);
      parseDigest(outcome.failureReceiptDigest, `${field}.failureReceiptDigest`);
      break;
    }
    default:
      sessionError(errorCode, `${field} has an unknown outcome kind`);
  }
}

export async function checkpointDigest(checkpoint: AgentCheckpoint) {
  const validated = await validateAgentCheckpoint(checkpoint);
  return validatedCheckpointDigest(validated);
}

// The checkpoint chain digest is always computed over the WIRE form (payload bytes
// included): the engine derives predecessorDigest the same way, so externalizing
// the payload in durable state must never change it. The aggregate computes it
// once at ingestion, while the bytes are present, and stores it on the turn.
function validatedCheckpointDigest(validated: AgentCheckpoint) {
  return digestStructuredValue(
    SESSION_CHECKPOINT_DIGEST_DOMAIN,
    SESSION_CHECKPOINT_DIGEST_SCHEMA_VERSION,
    validated,
  );
}

// Every externalized payload the state references, as blob digests (deduplicated,
// in durable order), including payload references duplicated in receipts. The host
// derives blob creation/deletion from
// the difference between successive states' sets.
export function sessionReferencedBlobDigests(state: SessionAggregateState): Digest[] {
  const digests = new Set<Digest>();
  const addCheckpoint = (checkpoint: StoredSessionCheckpoint) => {
    if (!("payloadBytes" in checkpoint)) digests.add(checkpoint.payloadDigest);
  };
  for (const turn of [...state.queuedTurns, ...(state.activeTurn === null ? [] : [state.activeTurn])]) {
    addCheckpoint(turn.checkpoint);
    if (turn.inputRef !== undefined) digests.add(turn.inputRef.digest);
  }
  for (const turn of state.terminalTurns) {
    addCheckpoint(turn.finalCheckpoint);
    if (turn.inputRef !== undefined) digests.add(turn.inputRef.digest);
    if (turn.status === "completed" && turn.resultPayloadRef !== undefined) digests.add(turn.resultPayloadRef.digest);
    if (turn.status === "failed" && turn.error.detailsRef !== undefined) digests.add(turn.error.detailsRef.digest);
  }
  for (const effect of state.effects) {
    if (effect.requestPayloadRef !== undefined) digests.add(effect.requestPayloadRef.digest);
    if (effect.settlement?.kind === "success" && effect.settlement.resultPayloadRef !== undefined) {
      digests.add(effect.settlement.resultPayloadRef.digest);
    }
  }
  for (const { outcome } of state.commandReceipts) {
    if (outcome.kind === "effect_settled" && outcome.settlement.kind === "success" && outcome.settlement.resultPayloadRef !== undefined) {
      digests.add(outcome.settlement.resultPayloadRef.digest);
    }
  }
  for (const reference of sessionBrokerBlobReferences(state)) digests.add(reference.digest);
  return [...digests];
}

export async function turnInputDigest(input: NormalizedValue) {
  return digestStructuredValue(
    SESSION_TURN_INPUT_DIGEST_DOMAIN,
    SESSION_TURN_INPUT_DIGEST_SCHEMA_VERSION,
    normalizeProtocolValue(input),
  );
}

export async function effectRequestDigest(request: Omit<EffectIntent, "requestDigest">) {
  const digestPayload = {
    service: request.service,
    operation: request.operation,
    replayPolicy: request.replayPolicy,
    payload: normalizeProtocolValue(request.payload),
    ...(request.parentOperationId === undefined
      ? {}
      : { parentOperationId: request.parentOperationId, ordinal: request.ordinal }),
  };
  return digestStructuredValue(
    SESSION_EFFECT_REQUEST_DIGEST_DOMAIN,
    SESSION_EFFECT_REQUEST_DIGEST_SCHEMA_VERSION,
    digestPayload,
  );
}

export function createSessionState(input: CreateSessionStateInput): SessionAggregateState {
  validatedExactFields(
    input,
    [
      "sessionId",
      "tenantId",
      "userId",
      "workspaceId",
      "runtimeRevisionDigest",
      "policySnapshotDigest",
      "emergencyOverlayDigest",
      "engineKind",
      "adapterAbiVersion",
      "checkpointSchemaVersion",
      "placementGeneration",
      "sandboxGeneration",
      "authorizationGeneration",
    ],
    [],
    "initialization",
    "INVALID_ARGUMENT",
  );
  const runtimeRevisionDigest = parseDigest(
    input.runtimeRevisionDigest,
    "runtimeRevisionDigest",
  );
  const state: SessionAggregateState = {
    schemaVersion: SESSION_STATE_SCHEMA_VERSION,
    sessionId: validatedIdentifier(input.sessionId, "sessionId"),
    tenantId: validatedIdentifier(input.tenantId, "tenantId"),
    userId: validatedIdentifier(input.userId, "userId"),
    workspaceId: validatedIdentifier(input.workspaceId, "workspaceId"),
    runtimeRevisionDigest,
    runtimePointer: {
      activeRevision: runtimeRevisionDigest,
      candidateRevision: null,
      previousRevision: null,
      switchGeneration: 1,
    },
    policySnapshotDigest: parseDigest(input.policySnapshotDigest, "policySnapshotDigest"),
    emergencyOverlayDigest: parseDigest(
      input.emergencyOverlayDigest,
      "emergencyOverlayDigest",
    ),
    engineKind: validatedEngineKind(input.engineKind, "engineKind"),
    adapterAbiVersion: validatedInteger(input.adapterAbiVersion, "adapterAbiVersion", 1),
    checkpointSchemaVersion: validatedInteger(
      input.checkpointSchemaVersion,
      "checkpointSchemaVersion",
      1,
    ),
    status: "ready",
    eventSequence: 0,
    publicEventSequence: 0,
    nextTurnSequence: 0,
    activeTurn: null,
    queuedTurns: [],
    terminalTurns: [],
    knownTurnIds: [],
    latestSettledTurn: null,
    effects: [],
    placementGeneration: validatedInteger(
      input.placementGeneration,
      "placementGeneration",
      0,
    ),
    sandboxGeneration: validatedInteger(input.sandboxGeneration, "sandboxGeneration", 0),
    authorizationGeneration: validatedInteger(
      input.authorizationGeneration,
      "authorizationGeneration",
      0,
    ),
    commandReceipts: [],
    publicEvents: [],
    turnAdmissionReceipts: [],
  };
  assertSessionInvariants(state);
  return state;
}

export interface MigrateSessionStateResult {
  readonly state: SessionAggregateState;
  readonly migrated: boolean;
  // Reserved for bounded migration rewrites. Current migrations retain legacy
  // inline payloads and never generate an unbounded set of blob writes.
  readonly blobs?: ReadonlyMap<Digest, Uint8Array>;
  readonly referencedBlobs?: readonly Digest[];
}

// Retain validated legacy bytes inline. A version migration must not write an
// unbounded number of blob keys; later engine updates replace one checkpoint.
async function migrateInlineCheckpoint(
  value: unknown,
  field: string,
): Promise<AgentCheckpoint> {
  let full: AgentCheckpoint;
  try {
    full = await validateAgentCheckpoint(value);
  } catch (error) {
    if (error instanceof ProtocolValidationError) {
      sessionError(
        "FAILED_PRECONDITION",
        `${field} is not a valid inline checkpoint: ${error.message}`,
      );
    }
    throw error;
  }
  return full;
}

export async function migrateSessionState(
  state: unknown,
): Promise<MigrateSessionStateResult> {
  const schemaVersion =
    typeof state === "object" && state !== null && !Array.isArray(state)
      ? (state as { readonly schemaVersion?: unknown }).schemaVersion
      : undefined;
  if (
    typeof state !== "object" ||
    state === null ||
    Array.isArray(state) ||
    (schemaVersion !== 1 &&
      schemaVersion !== 2 &&
      schemaVersion !== 3 &&
      schemaVersion !== 4 &&
      schemaVersion !== 5 &&
      schemaVersion !== 6)
  ) {
    return {
      state: state as SessionAggregateState,
      migrated: false,
    };
  }
  const legacy = validatedExactFields(
    state,
    schemaVersion === 1
      ? LEGACY_SESSION_STATE_V1_FIELDS
      : LEGACY_SESSION_STATE_V2_FIELDS,
    schemaVersion === 6 ? ["history"] : [],
    `legacy schema-v${schemaVersion} session state`,
    "FAILED_PRECONDITION",
  );
  const migrated = {
    ...structuredClone(legacy),
    schemaVersion: SESSION_STATE_SCHEMA_VERSION,
    ...(schemaVersion === 1
      ? {
          publicEventSequence: 0,
          publicEvents: [],
          turnAdmissionReceipts: [],
        }
      : {}),
  } as unknown as SessionAggregateState;
  // v5/v6 already externalize payloads; the rewrite must carry their blob set.
  if (schemaVersion === 5 || schemaVersion === 6) {
    return {
      state: migrated,
      migrated: true,
      referencedBlobs: sessionReferencedBlobDigests(migrated),
    };
  }
  if (
    schemaVersion <= 3 &&
    (!Array.isArray(migrated.effects) ||
      migrated.effects.some((effect) =>
        typeof effect !== "object" ||
        effect === null ||
        !("lastDispatch" in effect) ||
        effect.lastDispatch !== null
      ))
  ) {
    sessionError(
      "FAILED_PRECONDITION",
      `schema-v${schemaVersion} Session dispatch history lacks a provable provider route`,
    );
  }
  // Pre-v5 checkpoints retain their inline form with no added chain metadata.
  // Their next engine step derives the predecessor from the existing wire form.
  if (
    !Array.isArray(migrated.queuedTurns) ||
    !Array.isArray(migrated.terminalTurns) ||
    (migrated.activeTurn !== null && typeof migrated.activeTurn !== "object")
  ) {
    sessionError(
      "FAILED_PRECONDITION",
      `schema-v${schemaVersion} Session turn history is malformed`,
    );
  }
  const legacyTurn = (turn: unknown, field: string) => {
    if (typeof turn !== "object" || turn === null || Array.isArray(turn)) {
      sessionError("FAILED_PRECONDITION", `${field} is not a turn record`);
    }
    return turn as Record<string, unknown>;
  };
  const queuedTurns = [];
  for (const [index, entry] of migrated.queuedTurns.entries()) {
    const turn = legacyTurn(entry, `queuedTurns[${index}]`);
    const checkpoint = await migrateInlineCheckpoint(
      turn.checkpoint,
      `queuedTurns[${index}].checkpoint`,
    );
    queuedTurns.push({ ...turn, checkpoint });
  }
  let activeTurn = null;
  if (migrated.activeTurn !== null) {
    const turn = legacyTurn(migrated.activeTurn, "activeTurn");
    const checkpoint = await migrateInlineCheckpoint(
      turn.checkpoint,
      "activeTurn.checkpoint",
    );
    activeTurn = { ...turn, checkpoint };
  }
  const terminalTurns = [];
  for (const [index, entry] of migrated.terminalTurns.entries()) {
    const turn = legacyTurn(entry, `terminalTurns[${index}]`);
    const checkpoint = await migrateInlineCheckpoint(
      turn.finalCheckpoint,
      `terminalTurns[${index}].finalCheckpoint`,
    );
    terminalTurns.push({ ...turn, finalCheckpoint: checkpoint });
  }
  const retained = {
    ...migrated,
    queuedTurns,
    activeTurn,
    terminalTurns,
  } as unknown as SessionAggregateState;
  return {
    state: retained,
    migrated: true,
    referencedBlobs: sessionReferencedBlobDigests(retained),
  };
}

export function assertSessionInvariants(state: SessionAggregateState): void {
  validatedNormalizedValue(
    state,
    "session state",
    SESSION_STATE_MAX_ENCODED_BYTES,
    true,
    "FAILED_PRECONDITION",
    SESSION_STATE_MAX_ENCODED_ITEMS,
  );
  validatedExactFields(
    state,
    SESSION_STATE_FIELDS,
    ["history", "broker"],
    "session state",
    "FAILED_PRECONDITION",
  );
  if (
    !Array.isArray(state.queuedTurns) ||
    !Array.isArray(state.terminalTurns) ||
    !Array.isArray(state.knownTurnIds) ||
    !Array.isArray(state.effects) ||
    !Array.isArray(state.commandReceipts) ||
    !Array.isArray(state.publicEvents) ||
    !Array.isArray(state.turnAdmissionReceipts)
  ) {
    sessionError("FAILED_PRECONDITION", "session state collections must be arrays");
  }
  if (state.schemaVersion !== SESSION_STATE_SCHEMA_VERSION) {
    sessionError("FAILED_PRECONDITION", "unsupported session state schemaVersion");
  }
  assertSessionBrokerState(state);
  validatedIdentifier(state.sessionId, "state.sessionId");
  validatedIdentifier(state.tenantId, "state.tenantId");
  validatedIdentifier(state.userId, "state.userId");
  validatedIdentifier(state.workspaceId, "state.workspaceId");
  const runtimeRevisionDigest = parseDigest(
    state.runtimeRevisionDigest,
    "state.runtimeRevisionDigest",
  );
  const runtimePointer = validatedExactFields(
    state.runtimePointer,
    [
      "activeRevision",
      "candidateRevision",
      "previousRevision",
      "switchGeneration",
    ],
    [],
    "state.runtimePointer",
    "FAILED_PRECONDITION",
  );
  const activeRevision = parseDigest(
    runtimePointer.activeRevision,
    "state.runtimePointer.activeRevision",
  );
  const candidateRevision =
    runtimePointer.candidateRevision === null
      ? null
      : parseDigest(
          runtimePointer.candidateRevision,
          "state.runtimePointer.candidateRevision",
        );
  const previousRevision =
    runtimePointer.previousRevision === null
      ? null
      : parseDigest(
          runtimePointer.previousRevision,
          "state.runtimePointer.previousRevision",
        );
  validatedInteger(
    runtimePointer.switchGeneration,
    "state.runtimePointer.switchGeneration",
    1,
  );
  if (activeRevision !== runtimeRevisionDigest) {
    sessionError(
      "FAILED_PRECONDITION",
      "runtimePointer.activeRevision does not match runtimeRevisionDigest",
    );
  }
  const pointerRevisions = [activeRevision, candidateRevision, previousRevision].filter(
    (revision): revision is typeof activeRevision => revision !== null,
  );
  if (new Set(pointerRevisions).size !== pointerRevisions.length) {
    sessionError("FAILED_PRECONDITION", "runtime pointer revisions must not alias");
  }
  parseDigest(state.policySnapshotDigest, "state.policySnapshotDigest");
  parseDigest(state.emergencyOverlayDigest, "state.emergencyOverlayDigest");
  validatedEngineKind(state.engineKind, "state.engineKind");
  validatedInteger(state.adapterAbiVersion, "state.adapterAbiVersion", 1);
  validatedInteger(state.checkpointSchemaVersion, "state.checkpointSchemaVersion", 1);
  validatedInteger(state.eventSequence, "state.eventSequence", 0);
  validatedInteger(state.publicEventSequence, "state.publicEventSequence", 0);
  validatedInteger(state.nextTurnSequence, "state.nextTurnSequence", 0);
  validatedInteger(state.placementGeneration, "state.placementGeneration", 0);
  validatedInteger(state.sandboxGeneration, "state.sandboxGeneration", 0);
  validatedInteger(state.authorizationGeneration, "state.authorizationGeneration", 0);
  if (
    state.status !== "created" &&
    state.status !== "starting" &&
    state.status !== "ready" &&
    state.status !== "running" &&
    state.status !== "interrupted" &&
    state.status !== "failed" &&
    state.status !== "closed"
  ) {
    sessionError("FAILED_PRECONDITION", "unknown session status");
  }

  const commandThrough = state.history?.commandThrough ?? 0;
  const publicEventThrough = state.history?.publicEventThrough ?? 0;
  const turnThrough = state.history?.turnThrough ?? 0;
  if (state.history !== undefined) {
    const history = state.history;
    validatedExactFields(history, ["commandThrough", "publicEventThrough", "turnThrough",
      "runtimePointerAtCommandThrough", "latestSettledTurnAtTurnThrough", "publicEventAnchors",
      "dispatchStartReceipts", "runtimeRevisionDigests"], [], "state.history", "FAILED_PRECONDITION");
    for (const [name, value, maximum] of [
      ["commandThrough", commandThrough, state.eventSequence],
      ["publicEventThrough", publicEventThrough, state.publicEventSequence],
      ["turnThrough", turnThrough, state.nextTurnSequence],
    ] as const) {
      validatedInteger(value, `history.${name}`, 0);
      if (value > maximum) sessionError("FAILED_PRECONDITION", "history watermark exceeds its cursor");
    }
    const pointer = validatedExactFields(history.runtimePointerAtCommandThrough,
      ["activeRevision", "candidateRevision", "previousRevision", "switchGeneration"], [],
      "history.runtimePointerAtCommandThrough", "FAILED_PRECONDITION");
    parseDigest(pointer.activeRevision, "history activeRevision");
    if (pointer.candidateRevision !== null) parseDigest(pointer.candidateRevision, "history candidateRevision");
    if (pointer.previousRevision !== null) parseDigest(pointer.previousRevision, "history previousRevision");
    validatedInteger(pointer.switchGeneration, "history switchGeneration", 1);
    if ((turnThrough === 0) !== (history.latestSettledTurnAtTurnThrough === null)) {
      sessionError("FAILED_PRECONDITION", "archived terminal cursor lacks its last identity");
    }
    if (history.latestSettledTurnAtTurnThrough !== null) validatedIdentifier(history.latestSettledTurnAtTurnThrough, "history latestSettledTurn");
    if (!Array.isArray(history.publicEventAnchors) || !Array.isArray(history.dispatchStartReceipts) ||
      !Array.isArray(history.runtimeRevisionDigests)) sessionError("FAILED_PRECONDITION", "history anchors must be arrays");
    const anchorKeys = new Set<string>();
    for (const event of history.publicEventAnchors) {
      const key = JSON.stringify([event.type, "effectId" in event ? event.effectId : event.turnId]);
      if (event.sequence > publicEventThrough || anchorKeys.has(key)) sessionError("FAILED_PRECONDITION", "invalid or duplicate public event prefix anchor");
      anchorKeys.add(key);
    }
    for (const receipt of history.dispatchStartReceipts) {
      if (receipt.outcome.kind !== "dispatch_start_claimed" || receipt.committedEventSequence > commandThrough) {
        sessionError("FAILED_PRECONDITION", "invalid dispatch receipt prefix anchor");
      }
    }
    const revisions = new Set<Digest>();
    for (const digest of history.runtimeRevisionDigests) {
      parseDigest(digest, "history runtimeRevisionDigest");
      if (revisions.has(digest) || !state.terminalTurns.some((turn) => turn.finalCheckpoint.runtimeRevisionDigest === digest)) {
        sessionError("FAILED_PRECONDITION", "runtime prefix contains unused or duplicate revision evidence");
      }
      revisions.add(digest);
    }
  }
  const publicEventsWithAnchors = [...(state.history?.publicEventAnchors ?? []), ...state.publicEvents];
  const receiptsWithAnchors = [...(state.history?.dispatchStartReceipts ?? []), ...state.commandReceipts];
  const knownTurns = new Set<string>();
  for (const [index, turnId] of state.knownTurnIds.entries()) {
    const validated = validatedIdentifier(turnId, `state.knownTurnIds[${index}]`);
    if (knownTurns.has(validated)) {
      sessionError("FAILED_PRECONDITION", `duplicate known turn ${validated}`);
    }
    knownTurns.add(validated);
  }
  if (state.nextTurnSequence !== turnThrough + state.knownTurnIds.length) {
    sessionError("FAILED_PRECONDITION", "nextTurnSequence does not match admitted turn count");
  }
  const representedTurnIds = new Set<string>();
  for (const [index, turn] of state.terminalTurns.entries()) {
    validatedExactFields(
      turn,
      [
        "turnId",
        "sequence",
        "inputDigest",
        "finalCheckpoint",
        "turnLeaseGeneration",
        "leaseExpiresAt",
        "abortRequested",
        "abortReason",
        "status",
        "error",
      ],
      ["input", "inputRef", "result", "resultPayloadRef"],
      `state.terminalTurns[${index}]`,
      "FAILED_PRECONDITION",
    );
    if (
      !knownTurns.has(turn.turnId) ||
      state.knownTurnIds[turn.sequence - turnThrough] !== turn.turnId ||
      turn.sequence !== index + turnThrough
    ) {
      sessionError("FAILED_PRECONDITION", "terminal turn history is not FIFO admission order");
    }
    if (representedTurnIds.has(turn.turnId)) {
      sessionError("FAILED_PRECONDITION", "an admitted turn has more than one durable status");
    }
    representedTurnIds.add(turn.turnId);
    validatedIdentifier(turn.turnId, `state.terminalTurns[${index}].turnId`);
    validatedInteger(turn.sequence, `state.terminalTurns[${index}].sequence`, 0);
    assertStoredPayload(turn, "input", "inputRef", `state.terminalTurns[${index}]`);
    parseDigest(turn.inputDigest, `terminal turn ${turn.turnId} inputDigest`);
    const finalCheckpoint = parseStoredCheckpoint(turn.finalCheckpoint);
    checkpointMatchesSession(state, finalCheckpoint, turn.turnId, false);
    validatedInteger(turn.turnLeaseGeneration, "terminal turn lease generation", 1);
    validatedInteger(turn.leaseExpiresAt, "terminal turn lease expiry", 1);
    if (typeof turn.abortRequested !== "boolean") {
      sessionError("FAILED_PRECONDITION", "terminal abortRequested must be a boolean");
    }
    if (turn.abortRequested !== (turn.abortReason !== null)) {
      sessionError("FAILED_PRECONDITION", "terminal abortRequested and abortReason disagree");
    }
    if (turn.abortReason !== null) {
      validatedIdentifier(turn.abortReason, "terminal turn abortReason");
    }
    if (
      (turn.status === "completed" || turn.status === "failed") &&
      finalCheckpoint.kind !== "engine"
    ) {
      sessionError("FAILED_PRECONDITION", "terminal engine checkpoint must be engine kind");
    }
    if (turn.status === "completed") {
      assertStoredPayload(turn, "result", "resultPayloadRef", `state.terminalTurns[${index}]`);
      if (turn.error !== null) {
        sessionError("FAILED_PRECONDITION", "completed turn retained a terminal error");
      }
    } else if (turn.status === "failed") {
      const errorRecord = validatedExactFields(
        turn.error, ["code", "message", "retryable"], ["details", "detailsRef"],
        `state.terminalTurns[${index}].error`, "FAILED_PRECONDITION",
      );
      const { detailsRef, ...inlineError } = errorRecord;
      parseAgentError(inlineError, `state.terminalTurns[${index}].error`);
      if (Object.hasOwn(errorRecord, "detailsRef")) {
        if (Object.hasOwn(errorRecord, "details")) sessionError("FAILED_PRECONDITION", "error details and detailsRef are exclusive");
        validateSessionPayloadRef(detailsRef, `state.terminalTurns[${index}].error.detailsRef`);
      } else if (turn.error.details !== undefined) {
        validatedNormalizedValue(
          turn.error.details,
          `state.terminalTurns[${index}].error.details`,
          SESSION_VALUE_MAX_ENCODED_BYTES,
          true,
          "FAILED_PRECONDITION",
        );
      }
      if (turn.result !== null || Object.hasOwn(turn, "resultPayloadRef")) {
        sessionError("FAILED_PRECONDITION", "failed turn retained a terminal result");
      }
    } else if (turn.status === "aborted") {
      if (
        !turn.abortRequested ||
        turn.abortReason === null ||
        turn.result !== null ||
        Object.hasOwn(turn, "resultPayloadRef") ||
        turn.error !== null
      ) {
        sessionError("FAILED_PRECONDITION", "aborted turn terminal fields disagree");
      }
    } else {
      sessionError("FAILED_PRECONDITION", "unknown terminal turn status");
    }
  }
  const latestTerminal = state.terminalTurns.at(-1)?.turnId ?? state.history?.latestSettledTurnAtTurnThrough ?? null;
  if (state.latestSettledTurn !== latestTerminal) {
    sessionError("FAILED_PRECONDITION", "latestSettledTurn does not match terminal history");
  }
  if (state.latestSettledTurn !== null) {
    validatedIdentifier(state.latestSettledTurn, "state.latestSettledTurn");
  }

  let previousSequence = -1;
  for (const [index, turn] of state.queuedTurns.entries()) {
    validatedExactFields(
      turn,
      [
        "turnId",
        "sequence",
        "status",
        "inputDigest",
        "checkpoint",
        "turnLeaseGeneration",
        "leaseExpiresAt",
      ],
      ["input", "inputRef", "checkpointChainDigest", "cancelReason"],
      `state.queuedTurns[${index}]`,
      "FAILED_PRECONDITION",
    );
    if (turn.status !== "queued") {
      sessionError("FAILED_PRECONDITION", "queued turn status must be queued");
    }
    if (!knownTurns.has(turn.turnId)) {
      sessionError("FAILED_PRECONDITION", `queued turn ${turn.turnId} is not known`);
    }
    if (representedTurnIds.has(turn.turnId)) {
      sessionError("FAILED_PRECONDITION", "an admitted turn has more than one durable status");
    }
    representedTurnIds.add(turn.turnId);
    validatedIdentifier(turn.turnId, `state.queuedTurns[${index}].turnId`);
    validatedInteger(turn.sequence, `state.queuedTurns[${index}].sequence`, 0);
    if (turn.sequence <= previousSequence) {
      sessionError("FAILED_PRECONDITION", "queued turn sequence is not strict FIFO");
    }
    if (state.knownTurnIds[turn.sequence - turnThrough] !== turn.turnId) {
      sessionError("FAILED_PRECONDITION", "queued turn sequence does not match admission order");
    }
    previousSequence = turn.sequence;
    const checkpoint = parseStoredCheckpoint(turn.checkpoint);
    if (!("payloadBytes" in checkpoint) || turn.checkpointChainDigest !== undefined) {
      parseDigest(turn.checkpointChainDigest, `queued turn ${turn.turnId} checkpointChainDigest`);
    }
    checkpointMatchesSession(state, checkpoint, turn.turnId);
    if (checkpoint.kind !== "genesis" || checkpoint.checkpointSequence !== 0) {
      sessionError("FAILED_PRECONDITION", "a queued turn must retain its genesis checkpoint");
    }
    assertStoredPayload(turn, "input", "inputRef", `state.queuedTurns[${index}]`);
    parseDigest(turn.inputDigest, `queued turn ${turn.turnId} inputDigest`);
    validatedInteger(turn.turnLeaseGeneration, "queued turn lease generation", 1);
    validatedInteger(turn.leaseExpiresAt, "queued turn lease expiry", 1);
    if (turn.cancelReason !== undefined) validatedIdentifier(turn.cancelReason, "queued turn cancelReason");
  }

  if (state.activeTurn === null) {
    if (state.status === "running") {
      sessionError("FAILED_PRECONDITION", "a running session requires an active turn");
    }
    if (state.queuedTurns.length !== 0) {
      sessionError("FAILED_PRECONDITION", "a queued turn exists without an active FIFO head");
    }
  } else {
    const active = state.activeTurn;
    validatedExactFields(
      active,
      [
        "turnId",
        "sequence",
        "status",
        "inputDigest",
        "checkpoint",
        "turnLeaseGeneration",
        "leaseExpiresAt",
        "abortRequested",
        "abortReason",
        "activeEffectId",
      ],
      ["input", "inputRef", "checkpointChainDigest", "wallClockDeadline"],
      "state.activeTurn",
      "FAILED_PRECONDITION",
    );
    if (active.status !== "active" && active.status !== "needs_confirmation") {
      sessionError("FAILED_PRECONDITION", "unknown active turn status");
    }
    if (!knownTurns.has(active.turnId)) {
      sessionError("FAILED_PRECONDITION", "the active turn is not in knownTurnIds");
    }
    if (state.queuedTurns.some((turn) => turn.turnId === active.turnId)) {
      sessionError("FAILED_PRECONDITION", "the active turn is also queued");
    }
    if (representedTurnIds.has(active.turnId)) {
      sessionError("FAILED_PRECONDITION", "an admitted turn has more than one durable status");
    }
    representedTurnIds.add(active.turnId);
    validatedIdentifier(active.turnId, "state.activeTurn.turnId");
    validatedInteger(active.sequence, "state.activeTurn.sequence", 0);
    if (state.knownTurnIds[active.sequence - turnThrough] !== active.turnId) {
      sessionError("FAILED_PRECONDITION", "active turn sequence does not match admission order");
    }
    if (active.sequence !== turnThrough + state.terminalTurns.length) {
      sessionError("FAILED_PRECONDITION", "active turn does not follow terminal history");
    }
    if (
      state.queuedTurns[0] !== undefined &&
      state.queuedTurns[0].sequence <= active.sequence
    ) {
      sessionError("FAILED_PRECONDITION", "active turn is not the FIFO head");
    }
    const checkpoint = parseStoredCheckpoint(active.checkpoint);
    if (!("payloadBytes" in checkpoint) || active.checkpointChainDigest !== undefined) {
      parseDigest(active.checkpointChainDigest, `active turn ${active.turnId} checkpointChainDigest`);
    }
    checkpointMatchesSession(state, checkpoint, active.turnId);
    assertStoredPayload(active, "input", "inputRef", "state.activeTurn");
    parseDigest(active.inputDigest, `active turn ${active.turnId} inputDigest`);
    if (state.status !== "running") {
      sessionError("FAILED_PRECONDITION", "an active turn requires running session status");
    }
    if (active.abortRequested !== (active.abortReason !== null)) {
      sessionError("FAILED_PRECONDITION", "abortRequested and abortReason disagree");
    }
    if (typeof active.abortRequested !== "boolean") {
      sessionError("FAILED_PRECONDITION", "active abortRequested must be a boolean");
    }
    if (active.activeEffectId !== null) {
      validatedIdentifier(active.activeEffectId, "state.activeTurn.activeEffectId");
    }
    if (active.abortReason !== null) {
      validatedIdentifier(active.abortReason, "active turn abortReason");
    }
    validatedInteger(active.turnLeaseGeneration, "active turn lease generation", 1);
    validatedInteger(active.leaseExpiresAt, "active turn lease expiry", 1);
    if (active.wallClockDeadline !== undefined &&
      validatedInteger(active.wallClockDeadline, "active turn wall-clock deadline", 1) < active.leaseExpiresAt) {
      sessionError("FAILED_PRECONDITION", "active turn lease outlives its wall-clock deadline");
    }
  }

  if (representedTurnIds.size !== knownTurns.size) {
    sessionError(
      "FAILED_PRECONDITION",
      "every admitted turn must have exactly one durable status",
    );
  }
  for (const turnId of knownTurns) {
    if (!representedTurnIds.has(turnId)) {
      sessionError(
        "FAILED_PRECONDITION",
        "every admitted turn must have exactly one durable status",
      );
    }
  }

  const effectIds = new Set<string>();
  const effectsById = new Map<string, SessionEffect>();
  const invocationIds = new Set<string>();
  const unconsumedEffects: SessionEffect[] = [];
  for (const [index, effect] of state.effects.entries()) {
    validatedExactFields(
      effect,
      [
        "tenantId",
        "userId",
        "sessionId",
        "turnId",
        "effectId",
        "invocationId",
        "requestDigest",
        "service",
        "operation",
        "replayPolicy",
        "phase",
        "dispatchAttempt",
        "lastDispatch",
        "externalCommitId",
        "resultRef",
        "settlement",
        "consumedAtCheckpointSequence",
        "consumedByAbort",
      ],
      ["parentOperationId", "ordinal", "requestPayload", "requestPayloadRef"],
      `state.effects[${index}]`,
      "FAILED_PRECONDITION",
    );
    if (effectIds.has(effect.effectId) || invocationIds.has(effect.invocationId)) {
      sessionError("FAILED_PRECONDITION", "effect or invocation identity was reused");
    }
    effectIds.add(effect.effectId);
    effectsById.set(effect.effectId, effect);
    invocationIds.add(effect.invocationId);
    if (
      effect.phase !== "prepared" &&
      effect.phase !== "dispatched" &&
      effect.phase !== "externally_committed" &&
      effect.phase !== "blocked" &&
      effect.phase !== "settled"
    ) {
      sessionError("FAILED_PRECONDITION", "unknown effect phase");
    }
    const claimInput = {
      tenantId: effect.tenantId,
      userId: effect.userId,
      sessionId: effect.sessionId,
      turnId: effect.turnId,
      effectId: effect.effectId,
      invocationId: effect.invocationId,
      requestDigest: effect.requestDigest,
      service: effect.service,
      operation: effect.operation,
      replayPolicy: effect.replayPolicy,
      ...(effect.parentOperationId === undefined
        ? {}
        : { parentOperationId: effect.parentOperationId, ordinal: effect.ordinal }),
    };
    parseEffectClaim(claimInput);
    if (
      effect.tenantId !== state.tenantId ||
      effect.userId !== state.userId ||
      effect.sessionId !== state.sessionId ||
      !knownTurns.has(effect.turnId)
    ) {
      sessionError("FAILED_PRECONDITION", "effect authority identity does not match the session");
    }
    assertStoredPayload(effect, "requestPayload", "requestPayloadRef", `state.effects[${index}]`);
    validatedInteger(effect.dispatchAttempt, `effect ${effect.effectId} dispatchAttempt`, 0);
    if ((effect.dispatchAttempt === 0) !== (effect.lastDispatch === null)) {
      sessionError("FAILED_PRECONDITION", "dispatch attempt and durable dispatch metadata disagree");
    }
    if (effect.lastDispatch !== null) {
      validatedExactFields(
        effect.lastDispatch,
        [
          "dispatchAttempt",
          "turnLeaseGeneration",
          "placementGeneration",
          "sandboxGeneration",
          "authorizationGeneration",
          "deadline",
          "providerRequestId",
          "providerRouteDigest",
          "start",
        ],
        [],
        `state.effects[${index}].lastDispatch`,
        "FAILED_PRECONDITION",
      );
      validatedInteger(
        effect.lastDispatch.dispatchAttempt,
        `effect ${effect.effectId} last dispatch attempt`,
        1,
      );
      validatedInteger(
        effect.lastDispatch.turnLeaseGeneration,
        `effect ${effect.effectId} last dispatch turn lease generation`,
        1,
      );
      validatedInteger(
        effect.lastDispatch.placementGeneration,
        `effect ${effect.effectId} last dispatch placement generation`,
        0,
      );
      validatedInteger(
        effect.lastDispatch.sandboxGeneration,
        `effect ${effect.effectId} last dispatch sandbox generation`,
        0,
      );
      validatedInteger(
        effect.lastDispatch.authorizationGeneration,
        `effect ${effect.effectId} last dispatch authorization generation`,
        0,
      );
      validatedInteger(effect.lastDispatch.deadline, `effect ${effect.effectId} deadline`, 1);
      parseDispatchPermitClaims({
        ...claimInput,
        dispatchAttempt: effect.lastDispatch.dispatchAttempt,
        turnLeaseGeneration: effect.lastDispatch.turnLeaseGeneration,
        placementGeneration: effect.lastDispatch.placementGeneration,
        sandboxGeneration: effect.lastDispatch.sandboxGeneration,
        authorizationGeneration: effect.lastDispatch.authorizationGeneration,
        providerRouteDigest: effect.lastDispatch.providerRouteDigest,
        deadline: effect.lastDispatch.deadline,
      });
      if (effect.lastDispatch.providerRequestId !== null) {
        validatedIdentifier(
          effect.lastDispatch.providerRequestId,
          `effect ${effect.effectId} providerRequestId`,
        );
      }
      if (effect.lastDispatch.dispatchAttempt !== effect.dispatchAttempt) {
        sessionError("FAILED_PRECONDITION", "last dispatch metadata is not the current attempt");
      }
      if (effect.lastDispatch.start !== null) {
        const start = validatedExactFields(
          effect.lastDispatch.start,
          [
            "dispatchAttempt",
            "turnLeaseGeneration",
            "placementGeneration",
            "sandboxGeneration",
            "authorizationGeneration",
            "deadline",
            "providerRequestId",
            "providerRouteDigest",
            "commandDigest",
            "claimedEventSequence",
          ],
          [],
          `state.effects[${index}].lastDispatch.start`,
          "FAILED_PRECONDITION",
        );
        const commandDigest = parseDigest(
          start.commandDigest,
          `effect ${effect.effectId} start commandDigest`,
        );
        if (commandDigest === `sha256:${"0".repeat(64)}`) {
          sessionError("FAILED_PRECONDITION", "dispatch start commandDigest must not be zero");
        }
        const claimedEventSequence = validatedInteger(
          start.claimedEventSequence,
          `effect ${effect.effectId} start claimedEventSequence`,
          1,
        );
        if (
          claimedEventSequence > state.eventSequence ||
          start.dispatchAttempt !== effect.lastDispatch.dispatchAttempt ||
          start.turnLeaseGeneration !== effect.lastDispatch.turnLeaseGeneration ||
          start.placementGeneration !== effect.lastDispatch.placementGeneration ||
          start.sandboxGeneration !== effect.lastDispatch.sandboxGeneration ||
          start.authorizationGeneration !== effect.lastDispatch.authorizationGeneration ||
          start.deadline !== effect.lastDispatch.deadline ||
          start.providerRequestId !== effect.lastDispatch.providerRequestId ||
          start.providerRouteDigest !== effect.lastDispatch.providerRouteDigest
        ) {
          sessionError(
            "FAILED_PRECONDITION",
            "dispatch start claim does not match its durable dispatch attempt",
          );
        }
      }
    }
    if (effect.phase === "prepared" && effect.dispatchAttempt !== 0) {
      sessionError("FAILED_PRECONDITION", "a prepared effect cannot have a dispatch attempt");
    }
    if (
      (effect.phase === "dispatched" ||
        effect.phase === "externally_committed" ||
        effect.phase === "blocked") &&
      effect.dispatchAttempt < 1
    ) {
      sessionError("FAILED_PRECONDITION", `${effect.phase} effect lacks a dispatch attempt`);
    }
    if (effect.phase === "blocked" && effect.replayPolicy !== "confirm") {
      sessionError("FAILED_PRECONDITION", "only a confirm effect may be blocked");
    }
    const hasExternalCommitId = effect.externalCommitId !== null;
    const hasResultRef = effect.resultRef !== null;
    if (hasResultRef && !hasExternalCommitId) sessionError("FAILED_PRECONDITION", "result reference lacks an external commit identity");
    if (hasExternalCommitId) validatedIdentifier(effect.externalCommitId, "effect externalCommitId");
    if (hasResultRef) validatedIdentifier(effect.resultRef, "effect resultRef");
    if (effect.phase === "externally_committed" && !hasExternalCommitId) {
      sessionError("FAILED_PRECONDITION", "externally committed effect lacks external commit proof");
    }
    if (
      (effect.phase === "prepared" ||
        effect.phase === "dispatched" ||
        effect.phase === "blocked") &&
      hasExternalCommitId
    ) {
      sessionError("FAILED_PRECONDITION", `${effect.phase} effect retained external commit proof`);
    }
    if ((effect.phase === "settled") !== (effect.settlement !== null)) {
      sessionError("FAILED_PRECONDITION", "settlement payload and effect phase disagree");
    }
    if (effect.settlement !== null) {
      assertEffectSettlement(
        effect.settlement,
        `state.effects[${index}].settlement`,
        "FAILED_PRECONDITION",
      );
    }
    if (effect.consumedAtCheckpointSequence !== null) {
      validatedInteger(
        effect.consumedAtCheckpointSequence,
        `effect ${effect.effectId} consumed checkpoint sequence`,
        1,
      );
      if (effect.phase !== "settled") {
        sessionError("FAILED_PRECONDITION", "only a settled effect can be consumed");
      }
    }
    if (effect.consumedByAbort && effect.phase !== "settled") {
      sessionError("FAILED_PRECONDITION", "abort consumed a non-settled effect");
    }
    if (typeof effect.consumedByAbort !== "boolean") {
      sessionError("FAILED_PRECONDITION", "effect consumedByAbort must be a boolean");
    }
    if (effect.consumedAtCheckpointSequence !== null && effect.consumedByAbort) {
      sessionError("FAILED_PRECONDITION", "an effect settlement was consumed twice");
    }
    if (effect.consumedAtCheckpointSequence === null && !effect.consumedByAbort) {
      unconsumedEffects.push(effect);
    }
  }
  if (unconsumedEffects.length > 1) {
    sessionError("FAILED_PRECONDITION", "more than one external effect is active");
  }
  if (state.activeTurn === null) {
    if (unconsumedEffects.length !== 0) {
      sessionError("FAILED_PRECONDITION", "an effect is active without an active turn");
    }
  } else {
    const activeEffect =
      state.activeTurn.activeEffectId === null
        ? undefined
        : effectById(state, state.activeTurn.activeEffectId);
    if (state.activeTurn.activeEffectId === null && unconsumedEffects.length !== 0) {
      sessionError("FAILED_PRECONDITION", "activeEffectId does not name the active effect");
    }
    if (
      state.activeTurn.activeEffectId !== null &&
      (activeEffect === undefined ||
        unconsumedEffects.length !== 1 ||
        unconsumedEffects[0]?.effectId !== activeEffect.effectId ||
        activeEffect.turnId !== state.activeTurn.turnId)
    ) {
      sessionError("FAILED_PRECONDITION", "active effect and active turn disagree");
    }
    if (
      state.activeTurn.status === "needs_confirmation" &&
      activeEffect?.phase !== "blocked"
    ) {
      sessionError("FAILED_PRECONDITION", "needs_confirmation turn lacks a blocked effect");
    }
    if (
      activeEffect?.phase === "blocked" &&
      state.activeTurn.status !== "needs_confirmation"
    ) {
      sessionError("FAILED_PRECONDITION", "blocked effect and turn status disagree");
    }
  }

  if (state.publicEvents.length !== state.publicEventSequence - publicEventThrough) {
    sessionError(
      "FAILED_PRECONDITION",
      "publicEventSequence does not match the public event journal",
    );
  }
  const inputDigestByTurnId = new Map<string, string>();
  const terminalTurnById = new Map<string, (typeof state.terminalTurns)[number]>();
  for (const turn of state.terminalTurns) {
    inputDigestByTurnId.set(turn.turnId, turn.inputDigest);
    terminalTurnById.set(turn.turnId, turn);
  }
  for (const turn of state.queuedTurns) {
    inputDigestByTurnId.set(turn.turnId, turn.inputDigest);
  }
  if (state.activeTurn !== null) {
    inputDigestByTurnId.set(state.activeTurn.turnId, state.activeTurn.inputDigest);
  }
  const publicTurnIds = new Set<string>();
  const preparedEffectIds = new Set<string>();
  const externallyCommittedEffectIds = new Set<string>();
  const settledEffectIds = new Set<string>();
  const terminalEventTurnIds = new Set<string>();
  const turnsWithEarlierEvents = new Set<string>();
  let previousPublicSequence = 0;
  for (const [index, event] of publicEventsWithAnchors.entries()) {
    if (event === undefined) {
      sessionError("FAILED_PRECONDITION", "public event journal has a gap");
    }
    const eventField = `state.publicEvents[${index}]`;
    validatedInteger(event.sequence, `${eventField}.sequence`, 1);
    if (event.sequence <= previousPublicSequence || (event.sequence > publicEventThrough &&
      event.sequence !== publicEventThrough + index - (state.history?.publicEventAnchors.length ?? 0) + 1)) {
      sessionError("FAILED_PRECONDITION", "public event journal is not gap-free");
    }
    previousPublicSequence = event.sequence;
    validatedIdentifier(event.turnId, `${eventField}.turnId`);
    validatedInteger(event.turnSequence, `${eventField}.turnSequence`, 0);
    if (
      state.knownTurnIds[event.turnSequence - turnThrough] !== event.turnId ||
      terminalEventTurnIds.has(event.turnId)
    ) {
      sessionError("FAILED_PRECONDITION", "public event turn identity or order is inconsistent");
    }
    switch (event.type) {
      case "turn.accepted":
        validatedExactFields(
          event,
          ["sequence", "type", "turnId", "turnSequence", "status"],
          [],
          eventField,
          "FAILED_PRECONDITION",
        );
        if (
          (event.status !== "active" && event.status !== "queued") ||
          publicTurnIds.has(event.turnId) ||
          turnsWithEarlierEvents.has(event.turnId)
        ) {
          sessionError("FAILED_PRECONDITION", "public turn.accepted event is inconsistent");
        }
        publicTurnIds.add(event.turnId);
        break;
      case "model.effect.prepared":
      case "tool.effect.prepared":
      case "tool.externally_committed":
      case "model.settled":
      case "tool.settled":
      case "turn.needs_confirmation": {
        if (!publicTurnIds.has(event.turnId)) {
          sessionError(
            "FAILED_PRECONDITION",
            "public effect event precedes its turn.accepted event",
          );
        }
        const fields = [
          "sequence",
          "type",
          "turnId",
          "turnSequence",
          "effectId",
          "invocationId",
          "service",
          "operation",
        ];
        if (event.type === "tool.externally_committed") {
          fields.push("externalCommitId", "resultRef");
        } else if (event.type === "model.settled" || event.type === "tool.settled") {
          fields.push("settlementKind");
        }
        validatedExactFields(event, fields, [], eventField, "FAILED_PRECONDITION");
        validatedIdentifier(event.effectId, `${eventField}.effectId`);
        validatedIdentifier(event.invocationId, `${eventField}.invocationId`);
        validatedIdentifier(event.operation, `${eventField}.operation`);
        const effect = effectsById.get(event.effectId);
        if (
          effect === undefined ||
          effect.turnId !== event.turnId ||
          effect.invocationId !== event.invocationId ||
          effect.service !== event.service ||
          effect.operation !== event.operation
        ) {
          sessionError("FAILED_PRECONDITION", "public effect event is inconsistent");
        }
        const isModelEvent =
          event.type === "model.effect.prepared" || event.type === "model.settled";
        if (
          event.type !== "turn.needs_confirmation" &&
          isModelEvent !== (effect.service === "model")
        ) {
          sessionError("FAILED_PRECONDITION", "public effect event uses the wrong event family");
        }
        if (event.type === "model.effect.prepared" || event.type === "tool.effect.prepared") {
          if (
            preparedEffectIds.has(effect.effectId) ||
            externallyCommittedEffectIds.has(effect.effectId) ||
            settledEffectIds.has(effect.effectId)
          ) {
            sessionError("FAILED_PRECONDITION", "public effect preparation is duplicated or late");
          }
          preparedEffectIds.add(effect.effectId);
        } else if (event.type === "tool.externally_committed") {
          validatedIdentifier(event.externalCommitId, `${eventField}.externalCommitId`);
          if (event.resultRef !== null) validatedIdentifier(event.resultRef, `${eventField}.resultRef`);
          if (
            effect.service === "model" ||
            effect.externalCommitId !== event.externalCommitId ||
            effect.resultRef !== event.resultRef ||
            externallyCommittedEffectIds.has(effect.effectId) ||
            settledEffectIds.has(effect.effectId)
          ) {
            sessionError("FAILED_PRECONDITION", "public external commit event is inconsistent");
          }
          externallyCommittedEffectIds.add(effect.effectId);
        } else if (event.type === "model.settled" || event.type === "tool.settled") {
          if (
            event.settlementKind !== "success" &&
            event.settlementKind !== "error" &&
            event.settlementKind !== "interrupted_unknown" &&
            event.settlementKind !== "abandoned"
          ) {
            sessionError("FAILED_PRECONDITION", "public settlement kind is unknown");
          }
          if (
            effect.settlement?.kind !== event.settlementKind ||
            settledEffectIds.has(effect.effectId)
          ) {
            sessionError("FAILED_PRECONDITION", "public settlement event is inconsistent");
          }
          settledEffectIds.add(effect.effectId);
        } else if (
          effect.replayPolicy !== "confirm" ||
          externallyCommittedEffectIds.has(effect.effectId) ||
          settledEffectIds.has(effect.effectId)
        ) {
          sessionError(
            "FAILED_PRECONDITION",
            "public confirmation event is inconsistent",
          );
        }
        break;
      }
      case "turn.completed":
      case "turn.failed":
      case "turn.aborted": {
        if (!publicTurnIds.has(event.turnId)) {
          sessionError(
            "FAILED_PRECONDITION",
            "public terminal event precedes its turn.accepted event",
          );
        }
        validatedExactFields(
          event,
          ["sequence", "type", "turnId", "turnSequence"],
          [],
          eventField,
          "FAILED_PRECONDITION",
        );
        const terminalTurn = terminalTurnById.get(event.turnId);
        const expectedType =
          terminalTurn?.status === "completed"
            ? "turn.completed"
            : terminalTurn?.status === "failed"
              ? "turn.failed"
              : terminalTurn?.status === "aborted"
                ? "turn.aborted"
                : null;
        if (event.type !== expectedType || terminalEventTurnIds.has(event.turnId)) {
          sessionError("FAILED_PRECONDITION", "public terminal event is inconsistent");
        }
        terminalEventTurnIds.add(event.turnId);
        break;
      }
      default:
        sessionError("FAILED_PRECONDITION", "public event type is unknown");
    }
    turnsWithEarlierEvents.add(event.turnId);
  }

  const idempotencyKeyDigests = new Set<string>();
  const admissionEventSequences = new Set<number>();
  let previousAdmissionEventSequence = 0;
  for (const [index, receipt] of state.turnAdmissionReceipts.entries()) {
    validatedExactFields(
      receipt,
      [
        "idempotencyKeyDigest",
        "requestDigest",
        "inputDigest",
        "turnId",
        "turnSequence",
        "activated",
        "publicEventSequence",
      ],
      [],
      `state.turnAdmissionReceipts[${index}]`,
      "FAILED_PRECONDITION",
    );
    const idempotencyKeyDigest = parseDigest(
      receipt.idempotencyKeyDigest,
      `state.turnAdmissionReceipts[${index}].idempotencyKeyDigest`,
    );
    parseDigest(
      receipt.requestDigest,
      `state.turnAdmissionReceipts[${index}].requestDigest`,
    );
    parseDigest(receipt.inputDigest, `state.turnAdmissionReceipts[${index}].inputDigest`);
    validatedIdentifier(receipt.turnId, `state.turnAdmissionReceipts[${index}].turnId`);
    validatedInteger(
      receipt.turnSequence,
      `state.turnAdmissionReceipts[${index}].turnSequence`,
      0,
    );
    validatedInteger(
      receipt.publicEventSequence,
      `state.turnAdmissionReceipts[${index}].publicEventSequence`,
      1,
    );
    if (typeof receipt.activated !== "boolean") {
      sessionError("FAILED_PRECONDITION", "admission receipt activated must be a boolean");
    }
    if (idempotencyKeyDigests.has(idempotencyKeyDigest)) {
      sessionError("FAILED_PRECONDITION", "duplicate public idempotency key receipt");
    }
    idempotencyKeyDigests.add(idempotencyKeyDigest);
    const event = publicEventsWithAnchors.find((candidate) => candidate.sequence === receipt.publicEventSequence);
    if (
      event === undefined ||
      event.type !== "turn.accepted" ||
      receipt.publicEventSequence <= previousAdmissionEventSequence ||
      admissionEventSequences.has(receipt.publicEventSequence) ||
      receipt.turnId !== event.turnId ||
      receipt.turnSequence !== event.turnSequence ||
      receipt.activated !== (event.status === "active") ||
      inputDigestByTurnId.get(receipt.turnId) !== receipt.inputDigest
    ) {
      sessionError("FAILED_PRECONDITION", "public admission receipt is inconsistent");
    }
    previousAdmissionEventSequence = receipt.publicEventSequence;
    admissionEventSequences.add(receipt.publicEventSequence);
  }
  if (
    admissionEventSequences.size !== publicTurnIds.size ||
    publicEventsWithAnchors.some(
      (event) =>
        event.type === "turn.accepted" && !admissionEventSequences.has(event.sequence),
    )
  ) {
    sessionError("FAILED_PRECONDITION", "public turn.accepted event lacks its admission receipt");
  }

  const commandIds = new Set<string>();
  // One start claim receipt per (effect, attempt). A receipt for an earlier
  // attempt stays as that attempt's tombstone after recovery closed it as
  // unknown past its start grace and moved the effect to a new attempt.
  const dispatchStartReceiptKeys = new Set<string>();
  const dispatchStartKey = (effectId: string, attempt: number) => `${effectId}\u0000${attempt}`;
  if (state.commandReceipts.length !== state.eventSequence - commandThrough) {
    sessionError("FAILED_PRECONDITION", "eventSequence does not match command receipt count");
  }
  for (const [index, receipt] of receiptsWithAnchors.entries()) {
    validatedExactFields(
      receipt,
      ["commandId", "commandDigest", "committedEventSequence", "outcome"],
      [],
      `state.commandReceipts[${index}]`,
      "FAILED_PRECONDITION",
    );
    if (commandIds.has(receipt.commandId)) {
      sessionError("FAILED_PRECONDITION", "duplicate command receipt");
    }
    commandIds.add(receipt.commandId);
    validatedIdentifier(receipt.commandId, "receipt.commandId");
    parseDigest(receipt.commandDigest, "receipt.commandDigest");
    validatedInteger(receipt.committedEventSequence, "receipt event sequence", 1);
    if (receipt.committedEventSequence > commandThrough &&
      receipt.committedEventSequence !== commandThrough + index - (state.history?.dispatchStartReceipts.length ?? 0) + 1) {
      sessionError("FAILED_PRECONDITION", "command receipts are not in eventSequence order");
    }
    assertSessionCommandOutcome(
      receipt.outcome,
      `state.commandReceipts[${index}].outcome`,
      "FAILED_PRECONDITION",
    );
    if (receipt.outcome.kind === "dispatch_start_claimed") {
      const effect = effectById(state, receipt.outcome.effectId);
      const dispatch = parseDispatchPermitClaims(
        receipt.outcome.startPermit.dispatchPermitClaims,
      );
      const superseded = effect !== undefined && dispatch.dispatchAttempt < effect.dispatchAttempt;
      const lastDispatch = superseded ? undefined : effect?.lastDispatch;
      const start = lastDispatch?.start;
      if (
        effect === undefined ||
        (!superseded && (
          lastDispatch === null ||
          lastDispatch === undefined ||
          start === null ||
          start === undefined ||
          receipt.outcome.startPermit.claimedEventSequence !==
            start.claimedEventSequence ||
          receipt.outcome.startPermit.providerRequestId !== lastDispatch.providerRequestId ||
          receipt.outcome.startPermit.commandDigest !== start.commandDigest ||
          dispatch.dispatchAttempt !== effect.dispatchAttempt ||
          dispatch.dispatchAttempt !== lastDispatch.dispatchAttempt ||
          dispatch.turnLeaseGeneration !== lastDispatch.turnLeaseGeneration ||
          dispatch.placementGeneration !== lastDispatch.placementGeneration ||
          dispatch.sandboxGeneration !== lastDispatch.sandboxGeneration ||
          dispatch.authorizationGeneration !== lastDispatch.authorizationGeneration ||
          dispatch.providerRouteDigest !== lastDispatch.providerRouteDigest ||
          dispatch.deadline !== lastDispatch.deadline
        )) ||
        dispatchStartReceiptKeys.has(dispatchStartKey(effect.effectId, dispatch.dispatchAttempt)) ||
        receipt.outcome.startPermit.claimedEventSequence !==
          receipt.committedEventSequence ||
        dispatch.tenantId !== effect.tenantId ||
        dispatch.userId !== effect.userId ||
        dispatch.sessionId !== effect.sessionId ||
        dispatch.turnId !== effect.turnId ||
        dispatch.effectId !== effect.effectId ||
        dispatch.invocationId !== effect.invocationId ||
        dispatch.requestDigest !== effect.requestDigest ||
        dispatch.service !== effect.service ||
        dispatch.operation !== effect.operation ||
        dispatch.replayPolicy !== effect.replayPolicy ||
        dispatch.parentOperationId !== effect.parentOperationId ||
        dispatch.ordinal !== effect.ordinal
      ) {
        sessionError(
          "FAILED_PRECONDITION",
          "dispatch start receipt does not match its durable start tombstone",
        );
      }
      dispatchStartReceiptKeys.add(dispatchStartKey(effect.effectId, dispatch.dispatchAttempt));
    }
  }
  for (const effect of state.effects) {
    if (
      effect.lastDispatch !== null &&
      effect.lastDispatch.start !== null &&
      !dispatchStartReceiptKeys.has(dispatchStartKey(effect.effectId, effect.lastDispatch.dispatchAttempt))
    ) {
      sessionError(
        "FAILED_PRECONDITION",
        "dispatch start tombstone lacks its exact durable receipt",
      );
    }
  }

  const runtimeAnchor = state.history?.runtimePointerAtCommandThrough;
  let receiptActiveRevision: typeof activeRevision | null = runtimeAnchor?.activeRevision ?? null;
  let receiptCandidateRevision: typeof activeRevision | null = runtimeAnchor?.candidateRevision ?? null;
  let receiptPreviousRevision: typeof activeRevision | null = runtimeAnchor?.previousRevision ?? null;
  let receiptSwitchGeneration = runtimeAnchor?.switchGeneration ?? 1;
  const activatedRuntimeRevisions = new Set<typeof activeRevision>(state.history?.runtimeRevisionDigests ?? []);
  if (runtimeAnchor !== undefined) activatedRuntimeRevisions.add(runtimeAnchor.activeRevision);
  for (const receipt of state.commandReceipts) {
    const receiptOutcome = receipt.outcome;
    switch (receiptOutcome.kind) {
      case "runtime_revision_staged":
        receiptActiveRevision ??= receiptOutcome.activeRevision;
        if (
          receiptOutcome.activeRevision !== receiptActiveRevision ||
          receiptOutcome.switchGeneration !== receiptSwitchGeneration ||
          receiptCandidateRevision !== null ||
          receiptOutcome.candidateRevision === receiptActiveRevision ||
          receiptOutcome.candidateRevision === receiptPreviousRevision
        ) {
          sessionError(
            "FAILED_PRECONDITION",
            "runtime revision staging receipt does not follow pointer history",
          );
        }
        activatedRuntimeRevisions.add(receiptActiveRevision);
        receiptCandidateRevision = receiptOutcome.candidateRevision;
        break;
      case "runtime_candidate_discarded":
        if (
          receiptActiveRevision === null ||
          receiptOutcome.activeRevision !== receiptActiveRevision ||
          receiptOutcome.candidateRevision !== receiptCandidateRevision ||
          receiptOutcome.switchGeneration !== receiptSwitchGeneration
        ) {
          sessionError(
            "FAILED_PRECONDITION",
            "runtime candidate discard receipt does not follow pointer history",
          );
        }
        receiptCandidateRevision = null;
        break;
      case "runtime_revision_activated": {
        if (
          receiptActiveRevision === null ||
          receiptOutcome.previousRevision !== receiptActiveRevision ||
          receiptOutcome.activeRevision !== receiptCandidateRevision ||
          receiptOutcome.switchGeneration !== receiptSwitchGeneration + 1
        ) {
          sessionError(
            "FAILED_PRECONDITION",
            "runtime revision activation receipt does not follow pointer history",
          );
        }
        const priorActiveRevision: typeof activeRevision = receiptActiveRevision;
        receiptActiveRevision = receiptOutcome.activeRevision;
        receiptCandidateRevision = null;
        receiptPreviousRevision = priorActiveRevision;
        receiptSwitchGeneration += 1;
        activatedRuntimeRevisions.add(receiptActiveRevision);
        break;
      }
      case "runtime_revision_rolled_back": {
        if (
          receiptActiveRevision === null ||
          receiptCandidateRevision !== null ||
          receiptPreviousRevision === null ||
          receiptOutcome.activeRevision !== receiptPreviousRevision ||
          receiptOutcome.previousRevision !== receiptActiveRevision ||
          receiptOutcome.switchGeneration !== receiptSwitchGeneration + 1
        ) {
          sessionError(
            "FAILED_PRECONDITION",
            "runtime revision rollback receipt does not follow pointer history",
          );
        }
        const priorActiveRevision: typeof activeRevision = receiptActiveRevision;
        receiptActiveRevision = receiptPreviousRevision;
        receiptPreviousRevision = priorActiveRevision;
        receiptSwitchGeneration += 1;
        activatedRuntimeRevisions.add(receiptActiveRevision);
        break;
      }
      default:
        break;
    }
  }
  receiptActiveRevision ??= activeRevision;
  activatedRuntimeRevisions.add(receiptActiveRevision);
  if (
    receiptActiveRevision !== activeRevision ||
    receiptCandidateRevision !== candidateRevision ||
    receiptPreviousRevision !== previousRevision ||
    receiptSwitchGeneration !== state.runtimePointer.switchGeneration
  ) {
    sessionError(
      "FAILED_PRECONDITION",
      "runtime pointer does not match its durable command receipt history",
    );
  }
  for (const turn of state.terminalTurns) {
    if (!activatedRuntimeRevisions.has(turn.finalCheckpoint.runtimeRevisionDigest)) {
      sessionError(
        "FAILED_PRECONDITION",
        `terminal turn ${turn.turnId} names a runtime revision that was never active`,
      );
    }
  }
}

export async function validateSessionState(state: SessionAggregateState): Promise<void> {
  assertSessionInvariants(state);
  // Inline legacy values still bind their original semantic digests. Externalized
  // values were checked at ingestion; the host verifies their content-addressed
  // bytes on writes/reads without hydrating every historical payload here.
  const turns = [...state.queuedTurns, ...state.terminalTurns, ...(state.activeTurn === null ? [] : [state.activeTurn])];
  for (const turn of turns) {
    if (turn.inputRef === undefined && await turnInputDigest(turn.input) !== turn.inputDigest) {
      sessionError("DIGEST_MISMATCH", `turn ${turn.turnId} inputDigest is invalid`);
    }
    const checkpoint = "checkpoint" in turn ? turn.checkpoint : turn.finalCheckpoint;
    if ("payloadBytes" in checkpoint) {
      await validateAgentCheckpoint(checkpoint);
      if ("checkpointChainDigest" in turn && turn.checkpointChainDigest !== undefined && await validatedCheckpointDigest(checkpoint) !== turn.checkpointChainDigest) {
        sessionError("DIGEST_MISMATCH", `turn ${turn.turnId} checkpoint chain digest is invalid`);
      }
    }
  }
  for (const effect of state.effects) {
    if (effect.requestPayloadRef !== undefined) continue;
    const requestDigest = await effectRequestDigest({
      service: effect.service,
      operation: effect.operation,
      replayPolicy: effect.replayPolicy,
      payload: effect.requestPayload,
      ...(effect.parentOperationId === undefined
        ? {}
        : { parentOperationId: effect.parentOperationId, ordinal: effect.ordinal }),
    });
    if (requestDigest !== effect.requestDigest) {
      sessionError("DIGEST_MISMATCH", `effect ${effect.effectId} requestDigest is invalid`);
    }
  }
}

export function replaySessionPublicEvents(
  state: SessionAggregateState,
  afterSequenceInput: unknown,
  limitInput: unknown,
  archivedEvents: readonly SessionPublicEvent[] = [],
): SessionPublicEventReplay {
  assertSessionInvariants(state);
  const afterSequence = validatedInteger(afterSequenceInput, "afterSequence", 0);
  const limit = validatedInteger(limitInput, "limit", 1);
  if (afterSequence > state.publicEventSequence) {
    sessionError("INVALID_ARGUMENT", "afterSequence is ahead of the public event cursor");
  }
  if (limit > SESSION_PUBLIC_EVENT_REPLAY_MAX_EVENTS) {
    sessionError(
      "INVALID_ARGUMENT",
      `limit must not exceed ${SESSION_PUBLIC_EVENT_REPLAY_MAX_EVENTS}`,
    );
  }
  const publicActiveTurn =
    state.activeTurn !== null &&
    state.turnAdmissionReceipts.some(
      (receipt) => receipt.turnId === state.activeTurn?.turnId,
    )
      ? state.activeTurn
      : null;
  const through = state.history?.publicEventThrough ?? 0;
  const archivedCount = Math.min(limit, Math.max(0, through - afterSequence));
  if (archivedEvents.length !== archivedCount || archivedEvents.some((event, index) =>
    event.sequence !== afterSequence + index + 1 || event.sequence > through)) {
    sessionError("FAILED_PRECONDITION", "public replay requires its authenticated contiguous archive page");
  }
  const hotStart = Math.max(0, afterSequence - through);
  return {
    snapshot: {
      sessionId: state.sessionId,
      activeTurnId: publicActiveTurn?.turnId ?? null,
      turnStatus: publicActiveTurn?.status ?? null,
      lastEventSequence: state.publicEventSequence,
    },
    events: structuredClone(
      [...archivedEvents, ...state.publicEvents.slice(hotStart, hotStart + limit - archivedCount)],
    ),
  };
}

// A null authenticated lookup proves absence. Missing evidence must never be
// treated as a reusable identifier once any history has left the hot state.
function historyWitness<T>(
  state: SessionAggregateState,
  entry: object | undefined,
  keyField: string,
  expectedKey: string | number,
  valueField: string,
): T | undefined {
  if (entry === undefined) {
    if (state.history !== undefined) {
      sessionError("FAILED_PRECONDITION", `missing authenticated history lookup for ${keyField}`);
    }
    return undefined;
  }
  const record = entry as Record<string, unknown>;
  if (record[keyField] !== expectedKey || !Object.hasOwn(record, valueField)) {
    sessionError("FAILED_PRECONDITION", `history lookup is not bound to ${keyField}`);
  }
  const value = record[valueField];
  return value === null ? undefined : value as T;
}

export async function applySessionCommand(
  state: SessionAggregateState, command: SessionCommand, context?: SessionApplyContext,
): Promise<ApplySessionCommandResult> {
  if (command?.kind === "broker_operation") {
    return applySessionBrokerCommand(state, command, context,
      (inner, finalize) => applySessionCoreCommand(state, inner, context, finalize));
  }
  return applySessionCoreCommand(state, command, context);
}

async function applySessionCoreCommand(
  state: SessionAggregateState,
  command: Exclude<SessionCommand, { kind: "broker_operation" }>,
  context?: SessionApplyContext,
  brokerFinalize?: Parameters<SessionBrokerCoreApply>[1],
): Promise<ApplySessionCommandResult> {
  await validateSessionState(state);
  if (command === null || typeof command !== "object" || Array.isArray(command)) {
    sessionError("INVALID_ARGUMENT", "command must be an object");
  }
  if (brokerFinalize === undefined && state.broker !== undefined &&
    (command.kind === "commit_engine_step" || "effectId" in command)) {
    sessionError("FAILED_PRECONDITION", "broker-owned Session boundaries require a persisted broker proof");
  }
  validatedIdentifier(command.commandId, "commandId");
  validatedInteger(command.expectedEventSequence, "expectedEventSequence", 0);

  let commandFields: readonly string[];
  let optionalCommandFields: readonly string[] = [];
  switch (command.kind) {
    case "enqueue_turn":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "transactionTime",
        "turnId",
        "input",
        "inputDigest",
        "genesisCheckpoint",
        "turnLeaseGeneration",
        "leaseExpiresAt",
      ];
      optionalCommandFields = ["publicAdmission"];
      break;
    case "commit_engine_step":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "turnId",
        "fence",
        "transactionTime",
        "consumedSettlementEffectId",
        "effectIdentity",
        "step",
      ];
      break;
    case "dispatch_effect":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "turnId",
        "effectId",
        "invocationId",
        "requestDigest",
        "fence",
        "transactionTime",
        "deadline",
        "providerRouteDigest",
      ];
      optionalCommandFields = ["providerRequestId"];
      break;
    case "claim_dispatch_start":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "workspaceId",
        "turnId",
        "effectId",
        "invocationId",
        "requestDigest",
        "fence",
        "transactionTime",
        "dispatchAttempt",
        "providerRequestId",
        "providerRouteDigest",
        "dispatchPermitClaims",
        "commandDigest",
      ];
      break;
    case "recover_effect":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "turnId",
        "effectId",
        "invocationId",
        "requestDigest",
        "fence",
        "transactionTime",
        "deadline",
      ];
      optionalCommandFields = ["providerRequestId", "providerRouteDigest"];
      break;
    case "record_external_commit":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "turnId",
        "effectId",
        "invocationId",
        "requestDigest",
        "dispatchAttempt",
        "fence",
        "externalCommitId",
        "resultRef",
      ];
      break;
    case "settle_effect":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "turnId",
        "effectId",
        "invocationId",
        "requestDigest",
        "dispatchAttempt",
        "fence",
        "settlement",
      ];
      break;
    case "resolve_confirmation":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "turnId",
        "effectId",
        "invocationId",
        "requestDigest",
        "fence",
        "decision",
        "transactionTime",
        "deadline",
      ];
      optionalCommandFields = ["providerRequestId", "providerRouteDigest"];
      break;
    case "request_abort":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "turnId",
        "fence",
        "transactionTime",
        "reason",
      ];
      break;
    case "cancel_queued_turn":
      commandFields = ["kind", "commandId", "expectedEventSequence", "turnId", "transactionTime", "reason"];
      break;
    case "finalize_abort":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "turnId",
        "fence",
        "transactionTime",
      ];
      break;
    case "rotate_turn_lease":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "turnId",
        "fence",
        "transactionTime",
        "nextTurnLeaseGeneration",
        "nextLeaseExpiresAt",
      ];
      break;
    case "rotate_generations":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "nextPlacementGeneration",
        "nextSandboxGeneration",
        "nextAuthorizationGeneration",
        "nextEmergencyOverlayDigest",
      ];
      break;
    case "stage_runtime_revision":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "candidateRevision",
      ];
      break;
    case "discard_runtime_candidate":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "expectedCandidateRevision",
        "failureReceiptDigest",
      ];
      break;
    case "activate_runtime_revision":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "expectedActiveRevision",
        "expectedCandidateRevision",
        "expectedSwitchGeneration",
        "healthReceiptDigest",
        "migrationReceiptDigest",
      ];
      break;
    case "rollback_runtime_revision":
      commandFields = [
        "kind",
        "commandId",
        "expectedEventSequence",
        "expectedActiveRevision",
        "expectedPreviousRevision",
        "expectedSwitchGeneration",
        "failureReceiptDigest",
      ];
      break;
    default:
      sessionError("INVALID_ARGUMENT", "unknown session command kind");
  }
  validatedExactFields(
    command,
    commandFields,
    optionalCommandFields,
    command.kind,
    "INVALID_ARGUMENT",
  );
  validatedNormalizedValue(
    command,
    "command",
    SESSION_COMMAND_MAX_ENCODED_BYTES,
    false,
    "INVALID_ARGUMENT",
  );

  let commandDigest;
  try {
    commandDigest = await digestStructuredValue(
      "circulusd.state-app.session-command",
      SESSION_COMMAND_SCHEMA_VERSION,
      command,
    );
  } catch (error) {
    if (error instanceof ProtocolValidationError) {
      sessionError("INVALID_ARGUMENT", `command is not serializable: ${error.message}`);
    }
    throw error;
  }

  let validatedPublicAdmission:
    | {
        readonly idempotencyKeyDigest: Digest;
        readonly requestDigest: Digest;
        readonly input: NormalizedValue;
        readonly inputDigest: Digest;
      }
    | undefined;
  if (command.kind === "enqueue_turn" && command.publicAdmission !== undefined) {
    const admission = validatedExactFields(
      command.publicAdmission,
      ["authorizationGeneration", "idempotencyKeyDigest", "requestDigest"],
      ["tenantId", "actorSubjectId"],
      "publicAdmission",
      "INVALID_ARGUMENT",
    );
    validatePublicAdmissionAuthority(state, command);
    const input = validatedNormalizedValue(
      command.input,
      "input",
      SESSION_VALUE_MAX_ENCODED_BYTES,
      false,
      "INVALID_ARGUMENT",
    );
    const inputDigest = parseDigest(command.inputDigest, "inputDigest");
    if ((await turnInputDigest(input)) !== inputDigest) {
      sessionError("DIGEST_MISMATCH", "inputDigest does not bind the normalized turn input");
    }
    validatedPublicAdmission = {
      idempotencyKeyDigest: parseDigest(
        admission.idempotencyKeyDigest,
        "publicAdmission.idempotencyKeyDigest",
      ),
      requestDigest: parseDigest(
        admission.requestDigest,
        "publicAdmission.requestDigest",
      ),
      input,
      inputDigest,
    };
    const idempotencyKeyDigest = validatedPublicAdmission.idempotencyKeyDigest;
    const admissionReceipt = state.turnAdmissionReceipts.find(
      (receipt) => receipt.idempotencyKeyDigest === idempotencyKeyDigest,
    ) ?? historyWitness<TurnAdmissionReceipt>(state, context?.history?.admission,
      "idempotencyKeyDigest", idempotencyKeyDigest, "receipt");
    if (admissionReceipt !== undefined && admissionReceipt.idempotencyKeyDigest !== idempotencyKeyDigest) {
      sessionError("FAILED_PRECONDITION", "archived admission receipt has a different key");
    }
    if (admissionReceipt !== undefined) {
      if (
        admissionReceipt.requestDigest !== validatedPublicAdmission.requestDigest ||
        admissionReceipt.inputDigest !== validatedPublicAdmission.inputDigest
      ) {
        sessionError(
          "IDEMPOTENCY_CONFLICT",
          "public idempotency key was reused with a different semantic request",
        );
      }
      return {
        state,
        outcome: {
          kind: "turn_enqueued",
          turnId: admissionReceipt.turnId,
          turnSequence: admissionReceipt.turnSequence,
          activated: admissionReceipt.activated,
        },
        commandDigest,
        replayed: true,
      };
    }
  }

  const existingReceipt = state.commandReceipts.find(
    (receipt) => receipt.commandId === command.commandId,
  ) ?? historyWitness<CommandReceipt>(state, context?.history?.command,
    "commandId", command.commandId, "receipt");
  if (existingReceipt !== undefined) {
    if (existingReceipt.commandId !== command.commandId) sessionError("FAILED_PRECONDITION", "archived command receipt has a different identity");
    assertSessionCommandOutcome(existingReceipt.outcome, "archived command outcome", "FAILED_PRECONDITION");
    if (existingReceipt.commandDigest !== commandDigest) {
      sessionError(
        "IDEMPOTENCY_CONFLICT",
        `commandId ${command.commandId} was reused with a different digest`,
      );
    }
    const receiptOutcome = existingReceipt.outcome;
    if (receiptOutcome.kind === "dispatch_start_claimed") {
      const effect = effectById(state, receiptOutcome.effectId) ?? historyWitness<SessionEffect>(
        state, context?.history?.effect, "effectId", receiptOutcome.effectId, "record");
      const start = effect?.lastDispatch?.start;
      const dispatch = parseDispatchPermitClaims(
        receiptOutcome.startPermit.dispatchPermitClaims,
      );
      if (
        command.kind !== "claim_dispatch_start" ||
        effect === undefined ||
        start === null ||
        start === undefined ||
        command.workspaceId !== state.workspaceId ||
        dispatch.tenantId !== effect.tenantId ||
        dispatch.userId !== effect.userId ||
        dispatch.sessionId !== effect.sessionId ||
        dispatch.turnId !== effect.turnId ||
        dispatch.effectId !== effect.effectId ||
        dispatch.invocationId !== effect.invocationId ||
        dispatch.requestDigest !== effect.requestDigest ||
        dispatch.service !== effect.service ||
        dispatch.operation !== effect.operation ||
        dispatch.replayPolicy !== effect.replayPolicy ||
        dispatch.parentOperationId !== effect.parentOperationId ||
        dispatch.ordinal !== effect.ordinal ||
        dispatch.dispatchAttempt !== effect.dispatchAttempt ||
        dispatch.dispatchAttempt !== effect.lastDispatch?.dispatchAttempt ||
        dispatch.turnLeaseGeneration !== effect.lastDispatch.turnLeaseGeneration ||
        dispatch.placementGeneration !== effect.lastDispatch.placementGeneration ||
        dispatch.sandboxGeneration !== effect.lastDispatch.sandboxGeneration ||
        dispatch.authorizationGeneration !== effect.lastDispatch.authorizationGeneration ||
        dispatch.providerRouteDigest !== effect.lastDispatch.providerRouteDigest ||
        dispatch.deadline !== effect.lastDispatch.deadline ||
        receiptOutcome.startPermit.providerRequestId !==
          effect.lastDispatch.providerRequestId ||
        receiptOutcome.startPermit.commandDigest !== start.commandDigest ||
        receiptOutcome.startPermit.claimedEventSequence !==
          start.claimedEventSequence
      ) {
        sessionError(
          "FAILED_PRECONDITION",
          "dispatch start receipt does not match durable effect state",
        );
      }
      return {
        state,
        outcome: { ...structuredClone(receiptOutcome), fresh: false },
        commandDigest,
        replayed: true,
      };
    }
    const dispatchPermitClaims =
      receiptOutcome.kind === "effect_dispatched"
        ? receiptOutcome.dispatchPermitClaims
        : receiptOutcome.kind === "effect_recovered" && receiptOutcome.action === "retry"
          ? receiptOutcome.dispatchPermitClaims
          : receiptOutcome.kind === "confirmation_resolved" &&
              receiptOutcome.decision === "retry"
            ? receiptOutcome.dispatchPermitClaims
            : undefined;
    if (dispatchPermitClaims !== undefined) {
      const active = state.activeTurn;
      if (
        active === null ||
        dispatchPermitClaims.turnLeaseGeneration !== active.turnLeaseGeneration ||
        dispatchPermitClaims.placementGeneration !== state.placementGeneration ||
        dispatchPermitClaims.sandboxGeneration !== state.sandboxGeneration ||
        dispatchPermitClaims.authorizationGeneration !== state.authorizationGeneration
      ) {
        sessionError(
          "STALE_GENERATION",
          "a dispatch capability receipt cannot cross a generation rotation",
        );
      }
      if (active.abortRequested) {
        sessionError("ABORTED", "an aborted turn cannot replay a dispatch capability");
      }
      const effect = effectById(state, dispatchPermitClaims.effectId);
      if (
        active.activeEffectId !== dispatchPermitClaims.effectId ||
        effect === undefined ||
        effect.turnId !== active.turnId ||
        effect.phase !== "dispatched"
      ) {
        sessionError(
          "FAILED_PRECONDITION",
          "the dispatch capability receipt is no longer active",
        );
      }
      if (
        effect.dispatchAttempt !== dispatchPermitClaims.dispatchAttempt ||
        effect.lastDispatch?.dispatchAttempt !== dispatchPermitClaims.dispatchAttempt
      ) {
        sessionError(
          "STALE_DISPATCH_ATTEMPT",
          "the dispatch capability receipt names an older attempt",
        );
      }
      if (
        effect.requestDigest !== dispatchPermitClaims.requestDigest ||
        effect.invocationId !== dispatchPermitClaims.invocationId ||
        effect.lastDispatch.deadline !== dispatchPermitClaims.deadline ||
        effect.lastDispatch.turnLeaseGeneration !==
          dispatchPermitClaims.turnLeaseGeneration ||
        effect.lastDispatch.placementGeneration !== dispatchPermitClaims.placementGeneration ||
        effect.lastDispatch.sandboxGeneration !== dispatchPermitClaims.sandboxGeneration ||
        effect.lastDispatch.authorizationGeneration !==
          dispatchPermitClaims.authorizationGeneration ||
        effect.lastDispatch.providerRouteDigest !==
          dispatchPermitClaims.providerRouteDigest
      ) {
        sessionError(
          "FAILED_PRECONDITION",
          "the dispatch capability receipt does not match durable dispatch metadata",
        );
      }
    }
    return {
      state,
      outcome: structuredClone(existingReceipt.outcome),
      commandDigest,
      replayed: true,
    };
  }
  if (command.kind === "claim_dispatch_start") {
    const active = state.activeTurn;
    const effect = effectById(state, command.effectId);
    const lastDispatch = effect?.lastDispatch;
    const start = lastDispatch?.start;
    if (start !== null && start !== undefined) {
      if (effect === undefined || lastDispatch === null || lastDispatch === undefined) {
        sessionError("FAILED_PRECONDITION", "dispatch start state is incomplete");
      }
      let dispatch: ReturnType<typeof parseDispatchPermitClaims>;
      try {
        dispatch = parseDispatchPermitClaims(command.dispatchPermitClaims);
      } catch (error) {
        if (error instanceof ProtocolValidationError) {
          sessionError("FAILED_PRECONDITION", "dispatch start used a malformed permit proof");
        }
        throw error;
      }
      const providerRouteDigest = parseDigest(
        command.providerRouteDigest,
        "providerRouteDigest",
      );
      const providerRequestId = command.providerRequestId === null
        ? null
        : validatedIdentifier(command.providerRequestId, "providerRequestId");
      const providerCommandDigest = parseDigest(command.commandDigest, "commandDigest");
      const replayFence = validatedExactFields(
        command.fence,
        [
          "turnLeaseGeneration",
          "placementGeneration",
          "sandboxGeneration",
          "authorizationGeneration",
        ],
        [],
        "fence",
        "INVALID_ARGUMENT",
      );
      const dispatchAttempt = validatedInteger(
        command.dispatchAttempt,
        "dispatchAttempt",
        1,
      );
      validatedInteger(
        command.transactionTime,
        "transactionTime",
        0,
      );
      const workspaceId = validatedIdentifier(command.workspaceId, "workspaceId");
      if (
        active === null ||
        active.activeEffectId !== effect.effectId ||
        active.turnId !== command.turnId ||
        effect.phase !== "dispatched" ||
        workspaceId !== state.workspaceId ||
        validatedInteger(replayFence.turnLeaseGeneration, "fence.turnLeaseGeneration", 0) !==
          active.turnLeaseGeneration ||
        validatedInteger(replayFence.placementGeneration, "fence.placementGeneration", 0) !==
          state.placementGeneration ||
        validatedInteger(replayFence.sandboxGeneration, "fence.sandboxGeneration", 0) !==
          state.sandboxGeneration ||
        validatedInteger(
          replayFence.authorizationGeneration,
          "fence.authorizationGeneration",
          0,
        ) !== state.authorizationGeneration
      ) {
        sessionError(
          "FAILED_PRECONDITION",
          "dispatch start replay is no longer on the active dispatch fence",
        );
      }
      if (
        providerCommandDigest === `sha256:${"0".repeat(64)}` ||
        providerRouteDigest !== lastDispatch.providerRouteDigest ||
        providerRequestId !== lastDispatch.providerRequestId ||
        dispatchAttempt !== lastDispatch.dispatchAttempt ||
        dispatchAttempt !== effect.dispatchAttempt ||
        command.invocationId !== effect.invocationId ||
        command.requestDigest !== effect.requestDigest ||
        dispatch.tenantId !== effect.tenantId ||
        dispatch.userId !== effect.userId ||
        dispatch.sessionId !== effect.sessionId ||
        dispatch.turnId !== effect.turnId ||
        dispatch.effectId !== effect.effectId ||
        dispatch.invocationId !== effect.invocationId ||
        dispatch.requestDigest !== effect.requestDigest ||
        dispatch.service !== effect.service ||
        dispatch.operation !== effect.operation ||
        dispatch.replayPolicy !== effect.replayPolicy ||
        dispatch.parentOperationId !== effect.parentOperationId ||
        dispatch.ordinal !== effect.ordinal ||
        dispatch.dispatchAttempt !== lastDispatch.dispatchAttempt ||
        dispatch.turnLeaseGeneration !== lastDispatch.turnLeaseGeneration ||
        dispatch.placementGeneration !== lastDispatch.placementGeneration ||
        dispatch.sandboxGeneration !== lastDispatch.sandboxGeneration ||
        dispatch.authorizationGeneration !== lastDispatch.authorizationGeneration ||
        dispatch.providerRouteDigest !== lastDispatch.providerRouteDigest ||
        dispatch.deadline !== lastDispatch.deadline ||
        providerCommandDigest !== start.commandDigest
      ) {
        sessionError(
          "IDEMPOTENCY_CONFLICT",
          "dispatch start attempt was already claimed with another exact proof",
        );
      }
      return {
        state,
        outcome: {
          kind: "dispatch_start_claimed",
          effectId: effect.effectId,
          fresh: false,
          startPermit: {
            dispatchPermitClaims: dispatch,
            providerRequestId,
            commandDigest: providerCommandDigest,
            claimedEventSequence: start.claimedEventSequence,
          },
        },
        commandDigest,
        replayed: true,
      };
    }
  }
  if (
    command.kind !== "claim_dispatch_start" &&
    command.expectedEventSequence !== state.eventSequence
  ) {
    sessionError(
      "CONFLICT",
      `expected eventSequence ${command.expectedEventSequence}, current is ${state.eventSequence}`,
    );
  }

  if ("fence" in command) {
    const fenceFields = [
      "turnLeaseGeneration",
      "placementGeneration",
      "sandboxGeneration",
      "authorizationGeneration",
    ];
    validatedPlainObject(command.fence, "fence", "INVALID_ARGUMENT");
    for (const key of Reflect.ownKeys(command.fence)) {
      if (typeof key !== "string" || !fenceFields.includes(key)) {
        sessionError("INVALID_ARGUMENT", `unknown field ${String(key)} on fence`);
      }
    }
    for (const field of fenceFields) {
      if (!Object.prototype.hasOwnProperty.call(command.fence, field)) {
        sessionError("INVALID_ARGUMENT", `missing field ${field} on fence`);
      }
    }
    const active = state.activeTurn;
    if (active === null || active.turnId !== command.turnId) {
      sessionError("NOT_FOUND", `turn ${command.turnId} is not active`);
    }
    const fields = [
      ["turnLeaseGeneration", command.fence.turnLeaseGeneration, active.turnLeaseGeneration],
      ["placementGeneration", command.fence.placementGeneration, state.placementGeneration],
      ["sandboxGeneration", command.fence.sandboxGeneration, state.sandboxGeneration],
      [
        "authorizationGeneration",
        command.fence.authorizationGeneration,
        state.authorizationGeneration,
      ],
    ] as const;
    for (const [name, received, current] of fields) {
      validatedInteger(received, `fence.${name}`, 0);
      if (received !== current) {
        sessionError("STALE_GENERATION", `${name} is stale`);
      }
    }
    if (
      active.status === "needs_confirmation" &&
      command.kind !== "resolve_confirmation" &&
      command.kind !== "request_abort" &&
      command.kind !== "record_external_commit" &&
      command.kind !== "rotate_turn_lease"
    ) {
      sessionError("NEEDS_CONFIRMATION", "the active effect requires explicit confirmation");
    }
  }

  let next = structuredClone(state);
  let outcome: StoredSessionCommandOutcome;
  let turnPromotionTime: number | null = null;
  // Payload bytes this command externalized, keyed by blob digest; the tail hands
  // the newly referenced ones to the host as blobs.
  const ingestedPayloads = new Map<Digest, Uint8Array>();
  const appendPublicEvent = (event: SessionPublicEventInput): void => {
    if (next.publicEventSequence === Number.MAX_SAFE_INTEGER) {
      sessionError("FAILED_PRECONDITION", "public event sequence cannot be incremented safely");
    }
    next.publicEventSequence += 1;
    next.publicEvents.push({ sequence: next.publicEventSequence, ...event });
  };

  switch (command.kind) {
    case "enqueue_turn": {
      if (next.runtimePointer.candidateRevision !== null) {
        sessionError(
          "FAILED_PRECONDITION",
          "new turn admission is frozen while a runtime revision candidate is staged",
        );
      }
      if (next.activeTurn?.status === "needs_confirmation") {
        sessionError(
          "NEEDS_CONFIRMATION",
          "a blocked confirm effect prevents later turn admission",
        );
      }
      const turnId = validatedIdentifier(command.turnId, "turnId");
      const archivedTurn = next.knownTurnIds.includes(turnId) ? undefined
        : historyWitness<SessionTurnIdentity>(state, context?.history?.turn, "turnId", turnId, "record");
      if (archivedTurn !== undefined && archivedTurn.turnId !== turnId) sessionError("FAILED_PRECONDITION", "archived turn lookup has a different identity");
      if (next.knownTurnIds.includes(turnId) || archivedTurn !== undefined) {
        sessionError("ALREADY_EXISTS", `turn ${turnId} already exists`);
      }
      const transactionTime = validatedInteger(
        command.transactionTime,
        "transactionTime",
        0,
      );
      const input = validatedPublicAdmission?.input ?? validatedNormalizedValue(
        command.input,
        "input",
        SESSION_VALUE_MAX_ENCODED_BYTES,
        false,
        "INVALID_ARGUMENT",
      );
      const inputDigest = validatedPublicAdmission?.inputDigest ?? parseDigest(
        command.inputDigest,
        "inputDigest",
      );
      if (
        validatedPublicAdmission === undefined &&
        (await turnInputDigest(input)) !== inputDigest
      ) {
        sessionError("DIGEST_MISMATCH", "inputDigest does not bind the normalized turn input");
      }
      const turnLeaseGeneration = validatedInteger(
        command.turnLeaseGeneration,
        "turnLeaseGeneration",
        1,
      );
      const leaseExpiresAt = validatedInteger(command.leaseExpiresAt, "leaseExpiresAt", 1);
      // Admit against trusted host time, not the command-embedded time (see
      // commit_engine_step): a queued admission whose lease has since expired
      // must be rejected even if the command's own timestamp predates expiry.
      const verificationTime = context?.transactionTime ?? transactionTime;
      if (leaseExpiresAt <= verificationTime) {
        sessionError(
          "FAILED_PRECONDITION",
          "turn admission requires transactionTime < leaseExpiresAt",
        );
      }
      let checkpoint;
      try {
        checkpoint = await validateAgentCheckpoint(command.genesisCheckpoint);
      } catch (error) {
        if (error instanceof ProtocolValidationError) {
          sessionError("DIGEST_MISMATCH", `invalid genesis checkpoint: ${error.message}`);
        }
        throw error;
      }
      checkpointMatchesSession(next, checkpoint, turnId);
      if (checkpoint.kind !== "genesis") {
        sessionError("FAILED_PRECONDITION", "a newly admitted turn requires a genesis checkpoint");
      }
      // Externalize the genesis payload: the turn keeps the durable checkpoint form
      // plus the chain digest its first engine step must link to.
      const genesis = externalizeAgentCheckpoint(checkpoint);
      ingestedPayloads.set(genesis.checkpoint.payloadDigest, genesis.payloadBytes);
      const queuedTurn = {
        turnId,
        sequence: next.nextTurnSequence,
        status: "queued" as const,
        inputRef: await storeSessionPayload(input, ingestedPayloads),
        inputDigest,
        checkpoint: genesis.checkpoint,
        checkpointChainDigest: await validatedCheckpointDigest(checkpoint),
        turnLeaseGeneration,
        leaseExpiresAt,
      };
      next.nextTurnSequence += 1;
      next.knownTurnIds.push(turnId);
      const activated = next.activeTurn === null;
      if (activated) {
        // Under a trusted lease policy the lease is granted here from trusted
        // time, exactly as at promotion. The command's lease is the admission
        // record only: its caller must not choose how long the turn may run
        // without a renewal.
        const policy = context?.turnLeasePolicy;
        const wallClockDeadline = policy === undefined ? undefined : verificationTime + policy.maxTurnWallClockMs;
        next.activeTurn = {
          ...queuedTurn,
          ...(policy === undefined || wallClockDeadline === undefined ? {} : {
            leaseExpiresAt: Math.min(verificationTime + policy.turnLeaseTTLms, wallClockDeadline), wallClockDeadline,
          }),
          status: "active",
          abortRequested: false,
          abortReason: null,
          activeEffectId: null,
        };
        next.status = "running";
      } else {
        next.queuedTurns.push(queuedTurn);
      }
      outcome = {
        kind: "turn_enqueued",
        turnId,
        turnSequence: queuedTurn.sequence,
        activated,
      };
      if (validatedPublicAdmission !== undefined) {
        appendPublicEvent({
          type: "turn.accepted",
          turnId,
          turnSequence: queuedTurn.sequence,
          status: activated ? "active" : "queued",
        });
        const admissionReceipt: TurnAdmissionReceipt = {
          idempotencyKeyDigest: validatedPublicAdmission.idempotencyKeyDigest,
          requestDigest: validatedPublicAdmission.requestDigest,
          inputDigest,
          turnId,
          turnSequence: queuedTurn.sequence,
          activated,
          publicEventSequence: next.publicEventSequence,
        };
        next.turnAdmissionReceipts.push(admissionReceipt);
      }
      // Capacity is checked on the final candidate, after all events and receipts.
      break;
    }

    case "commit_engine_step": {
      const active = next.activeTurn;
      if (active === null || active.turnId !== command.turnId) {
        sessionError("NOT_FOUND", `turn ${command.turnId} is not active`);
      }
      const transactionTime = validatedInteger(
        command.transactionTime,
        "transactionTime",
        0,
      );
      // Authority/expiry decisions that gate new forward progress must use the
      // host's trusted transaction time, not the (possibly stale) time the caller
      // embedded in the command. command.transactionTime stays validated and part
      // of the command identity/digest; it is only the fallback when no host
      // context is supplied. Settlement/recovery paths keep command time to
      // preserve the durable recovery contract.
      const verificationTime = context?.transactionTime ?? transactionTime;
      if (verificationTime >= active.leaseExpiresAt) {
        sessionError(
          "FAILED_PRECONDITION",
          "engine step commit requires transactionTime < leaseExpiresAt",
        );
      }
      if (active.abortRequested) {
        sessionError("ABORTED", "an aborted turn cannot commit another engine step");
      }
      let step;
      try {
        step = parseEngineStepResult(command.step);
        await validateAgentCheckpoint(step.checkpoint);
      } catch (error) {
        if (error instanceof ProtocolValidationError) {
          sessionError("INVALID_ARGUMENT", `invalid engine step: ${error.message}`);
        }
        throw error;
      }
      if (step.kind === "effect_request") {
        validatedNormalizedValue(
          step.request.payload,
          "engine step effect request payload",
          SESSION_VALUE_MAX_ENCODED_BYTES,
          true,
          "INVALID_ARGUMENT",
        );
      } else if (step.kind === "turn_complete") {
        validatedNormalizedValue(
          step.result,
          "engine step turn result",
          SESSION_VALUE_MAX_ENCODED_BYTES,
          true,
          "INVALID_ARGUMENT",
        );
      } else if (step.kind === "turn_error" && step.error.details !== undefined) {
        validatedNormalizedValue(
          step.error.details,
          "engine step error details",
          SESSION_VALUE_MAX_ENCODED_BYTES,
          true,
          "INVALID_ARGUMENT",
        );
      }
      checkpointMatchesSession(next, step.checkpoint, active.turnId);
      if (step.checkpoint.kind !== "engine") {
        sessionError("FAILED_PRECONDITION", "an engine step must commit an engine checkpoint");
      }
      if (step.checkpoint.checkpointSequence !== active.checkpoint.checkpointSequence + 1) {
        sessionError("FAILED_PRECONDITION", "checkpointSequence must increment by exactly one");
      }
      // The predecessor chain digest was computed over its wire form at ingestion
      // and stored; the externalized checkpoint cannot be re-digested.
      const predecessorDigest = active.checkpointChainDigest ?? await validatedCheckpointDigest(active.checkpoint as AgentCheckpoint);
      if (step.checkpoint.predecessorDigest !== predecessorDigest) {
        sessionError(
          "DIGEST_MISMATCH",
          "checkpoint predecessorDigest does not match durable state",
        );
      }
      let consumedEffectId: string | null = null;
      if (active.activeEffectId === null) {
        if (command.consumedSettlementEffectId !== null) {
          sessionError("FAILED_PRECONDITION", "no active settlement exists to consume");
        }
      } else {
        const effect = effectById(next, active.activeEffectId);
        if (effect === undefined || effect.phase !== "settled") {
          sessionError("FAILED_PRECONDITION", "the active effect has not settled");
        }
        if (command.consumedSettlementEffectId !== effect.effectId) {
          sessionError(
            "FAILED_PRECONDITION",
            "the engine step did not consume the active settlement",
          );
        }
        if (effect.consumedAtCheckpointSequence !== null || effect.consumedByAbort) {
          sessionError("FAILED_PRECONDITION", "the settlement was already consumed");
        }
        effect.consumedAtCheckpointSequence = step.checkpoint.checkpointSequence;
        active.activeEffectId = null;
        consumedEffectId = effect.effectId;
      }

      let preparedEffectId: string | null = null;
      if (step.kind === "effect_request") {
        if (command.effectIdentity === null) {
          sessionError("INVALID_ARGUMENT", "effect_request requires effectIdentity");
        }
        const effectIdentityFields = ["effectId", "invocationId"];
        validatedPlainObject(command.effectIdentity, "effectIdentity", "INVALID_ARGUMENT");
        for (const key of Reflect.ownKeys(command.effectIdentity)) {
          if (typeof key !== "string" || !effectIdentityFields.includes(key)) {
            sessionError(
              "INVALID_ARGUMENT",
              `unknown field ${String(key)} on effectIdentity`,
            );
          }
        }
        const effectId = validatedIdentifier(
          command.effectIdentity.effectId,
          "effectIdentity.effectId",
        );
        const invocationId = validatedIdentifier(
          command.effectIdentity.invocationId,
          "effectIdentity.invocationId",
        );
        const requestDigest = await effectRequestDigest({
          service: step.request.service,
          operation: step.request.operation,
          replayPolicy: step.request.replayPolicy,
          payload: step.request.payload,
          ...(step.request.parentOperationId === undefined
            ? {}
            : {
                parentOperationId: step.request.parentOperationId,
                ordinal: step.request.ordinal,
              }),
        });
        if (step.request.requestDigest !== requestDigest) {
          sessionError(
            "DIGEST_MISMATCH",
            "requestDigest does not bind the normalized effect intent",
          );
        }
        const hotEffect = next.effects.some((effect) => effect.effectId === effectId);
        const hotInvocation = next.effects.some((effect) => effect.invocationId === invocationId);
        const archivedEffect = hotEffect ? undefined : historyWitness<SessionEffect>(
          state, context?.history?.effect, "effectId", effectId, "record");
        const archivedInvocation = hotInvocation ? undefined : historyWitness<SessionInvocationIdentity>(
          state, context?.history?.invocation, "invocationId", invocationId, "record");
        if ((archivedEffect !== undefined && archivedEffect.effectId !== effectId) ||
          (archivedInvocation !== undefined && archivedInvocation.invocationId !== invocationId)) {
          sessionError("FAILED_PRECONDITION", "archived effect lookup has a different identity");
        }
        if (hotEffect || hotInvocation || archivedEffect !== undefined || archivedInvocation !== undefined) {
          sessionError("ALREADY_EXISTS", "effectId or invocationId was already used");
        }
        const claimSource = {
          tenantId: next.tenantId,
          userId: next.userId,
          sessionId: next.sessionId,
          turnId: active.turnId,
          effectId,
          invocationId,
          requestDigest,
          service: step.request.service,
          operation: step.request.operation,
          replayPolicy: step.request.replayPolicy,
          ...(step.request.parentOperationId === undefined
            ? {}
            : {
                parentOperationId: step.request.parentOperationId,
                ordinal: step.request.ordinal,
              }),
        };
        const claim = parseEffectClaim(claimSource);
        next.effects.push({
          ...claim,
          phase: "prepared",
          dispatchAttempt: 0,
          lastDispatch: null,
          requestPayloadRef: await storeSessionPayload(step.request.payload, ingestedPayloads),
          externalCommitId: null,
          resultRef: null,
          settlement: null,
          consumedAtCheckpointSequence: null,
          consumedByAbort: false,
        });
        active.activeEffectId = effectId;
        preparedEffectId = effectId;
      } else if (command.effectIdentity !== null) {
        sessionError("INVALID_ARGUMENT", `${step.kind} cannot allocate an effect identity`);
      }

      const committed = externalizeAgentCheckpoint(step.checkpoint);
      ingestedPayloads.set(committed.checkpoint.payloadDigest, committed.payloadBytes);
      active.checkpoint = committed.checkpoint;
      active.checkpointChainDigest = await validatedCheckpointDigest(step.checkpoint);
      let status: "active" | "completed" | "failed" = "active";
      if (step.kind === "turn_complete" || step.kind === "turn_error") {
        if (active.activeEffectId !== null) {
          sessionError(
            "FAILED_PRECONDITION",
            "a terminal engine step cannot retain an active effect",
          );
        }
        status = step.kind === "turn_complete" ? "completed" : "failed";
        turnPromotionTime = verificationTime;
        const terminalTurnBase = {
          turnId: active.turnId,
          sequence: active.sequence,
          ...storedInput(active),
          inputDigest: active.inputDigest,
          finalCheckpoint: committed.checkpoint,
          turnLeaseGeneration: active.turnLeaseGeneration,
          leaseExpiresAt: active.leaseExpiresAt,
          abortRequested: active.abortRequested,
          abortReason: active.abortReason,
        };
        if (step.kind === "turn_complete") {
          next.terminalTurns.push({
            ...terminalTurnBase,
            status: "completed",
            resultPayloadRef: await storeSessionPayload(step.result, ingestedPayloads),
            error: null,
          });
        } else {
          next.terminalTurns.push({
            ...terminalTurnBase,
            status: "failed",
            result: null,
            error: step.error.details === undefined
              ? structuredClone(step.error)
              : {
                code: step.error.code, message: step.error.message, retryable: step.error.retryable,
                detailsRef: await storeSessionPayload(step.error.details, ingestedPayloads),
              },
          });
        }
        next.latestSettledTurn = active.turnId;
        next.activeTurn = null;
        next.status = "ready";
      }
      outcome = {
        kind: "engine_step_committed",
        turnId: active.turnId,
        boundaryKind: step.kind,
        checkpointSequence: step.checkpoint.checkpointSequence,
        consumedEffectId,
        preparedEffectId,
        status,
      };
      break;
    }

    case "dispatch_effect": {
      const active = next.activeTurn;
      const effect = effectById(next, command.effectId);
      if (
        active === null ||
        active.activeEffectId !== command.effectId ||
        effect === undefined ||
        effect.turnId !== command.turnId
      ) {
        sessionError("NOT_FOUND", `effect ${command.effectId} is not active`);
      }
      if (active.abortRequested) {
        sessionError("ABORTED", "an aborted turn cannot issue a dispatch permit");
      }
      if (
        effect.invocationId !== command.invocationId ||
        effect.requestDigest !== command.requestDigest
      ) {
        sessionError("DIGEST_MISMATCH", "effect identity or requestDigest does not match");
      }
      if (effect.phase !== "prepared") {
        sessionError("FAILED_PRECONDITION", "only a prepared effect can be dispatched");
      }
      const transactionTime = validatedInteger(
        command.transactionTime,
        "transactionTime",
        0,
      );
      const deadline = validatedInteger(command.deadline, "deadline", 1);
      // Authorizing a new dispatch is forward progress: gate it on trusted host
      // time so a stale command time cannot dispatch past the real deadline. The
      // deadline<=leaseExpiresAt bound stays state-based.
      const verificationTime = context?.transactionTime ?? transactionTime;
      if (verificationTime >= deadline || deadline > active.leaseExpiresAt) {
        sessionError(
          "FAILED_PRECONDITION",
          "dispatch requires transactionTime < deadline <= leaseExpiresAt",
        );
      }
      const providerRouteDigest = parseDigest(
        command.providerRouteDigest,
        "providerRouteDigest",
      );
      if (providerRouteDigest === `sha256:${"0".repeat(64)}`) {
        sessionError("INVALID_ARGUMENT", "providerRouteDigest must not be the zero digest");
      }
      effect.phase = "dispatched";
      effect.dispatchAttempt += 1;
      effect.lastDispatch = {
        dispatchAttempt: effect.dispatchAttempt,
        turnLeaseGeneration: active.turnLeaseGeneration,
        placementGeneration: next.placementGeneration,
        sandboxGeneration: next.sandboxGeneration,
        authorizationGeneration: next.authorizationGeneration,
        deadline,
        providerRouteDigest,
        start: null,
        providerRequestId:
          command.providerRequestId === undefined || command.providerRequestId === null
            ? null
            : validatedIdentifier(command.providerRequestId, "providerRequestId"),
      };
      const dispatchPermitClaims = parseDispatchPermitClaims({
        tenantId: effect.tenantId,
        userId: effect.userId,
        sessionId: effect.sessionId,
        turnId: effect.turnId,
        effectId: effect.effectId,
        invocationId: effect.invocationId,
        requestDigest: effect.requestDigest,
        service: effect.service,
        operation: effect.operation,
        replayPolicy: effect.replayPolicy,
        ...(effect.parentOperationId === undefined
          ? {}
          : { parentOperationId: effect.parentOperationId, ordinal: effect.ordinal }),
        dispatchAttempt: effect.dispatchAttempt,
        turnLeaseGeneration: active.turnLeaseGeneration,
        placementGeneration: next.placementGeneration,
        sandboxGeneration: next.sandboxGeneration,
        authorizationGeneration: next.authorizationGeneration,
        providerRouteDigest,
        deadline,
      });
      outcome = { kind: "effect_dispatched", effectId: effect.effectId, dispatchPermitClaims };
      break;
    }

    case "claim_dispatch_start": {
      const active = next.activeTurn;
      const effect = effectById(next, command.effectId);
      if (
        active === null ||
        active.activeEffectId !== command.effectId ||
        effect === undefined ||
        effect.turnId !== command.turnId
      ) {
        sessionError("NOT_FOUND", `effect ${command.effectId} is not active`);
      }
      if (active.abortRequested) {
        sessionError("ABORTED", "an aborted turn cannot claim a dispatch start");
      }
      const workspaceId = validatedIdentifier(command.workspaceId, "workspaceId");
      if (workspaceId !== next.workspaceId) {
        sessionError("FAILED_PRECONDITION", "dispatch start workspace does not match");
      }
      if (
        effect.invocationId !== command.invocationId ||
        effect.requestDigest !== command.requestDigest
      ) {
        sessionError("DIGEST_MISMATCH", "effect identity or requestDigest does not match");
      }
      const lastDispatch = effect.lastDispatch;
      if (effect.phase !== "dispatched" || lastDispatch === null) {
        sessionError(
          "FAILED_PRECONDITION",
          "only the current dispatched effect can claim a provider start",
        );
      }
      if (lastDispatch.start !== null) {
        sessionError("IDEMPOTENCY_CONFLICT", "dispatch start was already claimed");
      }
      validatedInteger(command.transactionTime, "transactionTime", 0);
      const transactionTime = validatedInteger(
        context?.transactionTime ?? command.transactionTime,
        context === undefined ? "transactionTime" : "host transactionTime",
        0,
      );
      if (transactionTime >= lastDispatch.deadline) {
        sessionError("FAILED_PRECONDITION", "dispatch start claim exceeded its deadline");
      }
      const dispatchAttempt = validatedInteger(
        command.dispatchAttempt,
        "dispatchAttempt",
        1,
      );
      const providerRequestId = command.providerRequestId === null
        ? null
        : validatedIdentifier(command.providerRequestId, "providerRequestId");
      const providerRouteDigest = parseDigest(
        command.providerRouteDigest,
        "providerRouteDigest",
      );
      const providerCommandDigest = parseDigest(command.commandDigest, "commandDigest");
      if (
        providerRouteDigest === `sha256:${"0".repeat(64)}` ||
        providerCommandDigest === `sha256:${"0".repeat(64)}`
      ) {
        sessionError("INVALID_ARGUMENT", "dispatch start digests must not be zero");
      }
      let dispatch: ReturnType<typeof parseDispatchPermitClaims>;
      try {
        dispatch = parseDispatchPermitClaims(command.dispatchPermitClaims);
      } catch (error) {
        if (error instanceof ProtocolValidationError) {
          sessionError("FAILED_PRECONDITION", "dispatch start used a malformed permit proof");
        }
        throw error;
      }
      const issuingReceipt = next.commandReceipts.find((receipt) => receipt.committedEventSequence === command.expectedEventSequence)
        ?? historyWitness<CommandReceipt>(state, context?.history?.issuingReceipt,
          "eventSequence", command.expectedEventSequence, "receipt");
      if (issuingReceipt !== undefined && issuingReceipt.committedEventSequence !== command.expectedEventSequence) {
        sessionError("FAILED_PRECONDITION", "archived issuing receipt has a different sequence");
      }
      const issuedDispatchPermitClaims =
        issuingReceipt?.outcome.kind === "effect_dispatched"
          ? issuingReceipt.outcome.dispatchPermitClaims
          : issuingReceipt?.outcome.kind === "effect_recovered" &&
              issuingReceipt.outcome.action === "retry"
            ? issuingReceipt.outcome.dispatchPermitClaims
            : issuingReceipt?.outcome.kind === "confirmation_resolved" &&
                issuingReceipt.outcome.decision === "retry"
              ? issuingReceipt.outcome.dispatchPermitClaims
              : undefined;
      if (issuedDispatchPermitClaims === undefined) {
        sessionError(
          "FAILED_PRECONDITION",
          "dispatch start expectedEventSequence does not identify a dispatch permit receipt",
        );
      }
      const issuedDispatchBytes = encodeCanonicalCbor(issuedDispatchPermitClaims);
      const claimedDispatchBytes = encodeCanonicalCbor(dispatch);
      if (
        issuedDispatchBytes.byteLength !== claimedDispatchBytes.byteLength ||
        issuedDispatchBytes.some(
          (byte, index) => byte !== claimedDispatchBytes[index],
        )
      ) {
        sessionError(
          "FAILED_PRECONDITION",
          "dispatch start does not match the permit issued at expectedEventSequence",
        );
      }
      if (
        dispatchAttempt !== effect.dispatchAttempt ||
        dispatchAttempt !== lastDispatch.dispatchAttempt ||
        providerRequestId !== lastDispatch.providerRequestId ||
        providerRouteDigest !== lastDispatch.providerRouteDigest ||
        dispatch.tenantId !== effect.tenantId ||
        dispatch.userId !== effect.userId ||
        dispatch.sessionId !== effect.sessionId ||
        dispatch.turnId !== effect.turnId ||
        dispatch.effectId !== effect.effectId ||
        dispatch.invocationId !== effect.invocationId ||
        dispatch.requestDigest !== effect.requestDigest ||
        dispatch.service !== effect.service ||
        dispatch.operation !== effect.operation ||
        dispatch.replayPolicy !== effect.replayPolicy ||
        dispatch.parentOperationId !== effect.parentOperationId ||
        dispatch.ordinal !== effect.ordinal ||
        dispatch.dispatchAttempt !== lastDispatch.dispatchAttempt ||
        dispatch.turnLeaseGeneration !== lastDispatch.turnLeaseGeneration ||
        dispatch.placementGeneration !== lastDispatch.placementGeneration ||
        dispatch.sandboxGeneration !== lastDispatch.sandboxGeneration ||
        dispatch.authorizationGeneration !== lastDispatch.authorizationGeneration ||
        dispatch.providerRouteDigest !== lastDispatch.providerRouteDigest ||
        dispatch.deadline !== lastDispatch.deadline
      ) {
        sessionError(
          "FAILED_PRECONDITION",
          "dispatch start claim does not match the durable dispatch permit",
        );
      }
      // The command fence was checked against the current generations above.
      // The permit it claims must also have been issued under them: a rotation
      // after dispatch revokes an unclaimed permit, as for a replayed one.
      if (
        lastDispatch.turnLeaseGeneration !== active.turnLeaseGeneration ||
        lastDispatch.placementGeneration !== next.placementGeneration ||
        lastDispatch.sandboxGeneration !== next.sandboxGeneration ||
        lastDispatch.authorizationGeneration !== next.authorizationGeneration
      ) {
        sessionError(
          "STALE_GENERATION",
          "a dispatch permit cannot be claimed across a generation rotation",
        );
      }
      if (next.eventSequence === Number.MAX_SAFE_INTEGER) {
        sessionError("FAILED_PRECONDITION", "eventSequence cannot be incremented safely");
      }
      const claimedEventSequence = next.eventSequence + 1;
      lastDispatch.start = {
        dispatchAttempt,
        turnLeaseGeneration: lastDispatch.turnLeaseGeneration,
        placementGeneration: lastDispatch.placementGeneration,
        sandboxGeneration: lastDispatch.sandboxGeneration,
        authorizationGeneration: lastDispatch.authorizationGeneration,
        deadline: lastDispatch.deadline,
        providerRequestId,
        providerRouteDigest,
        commandDigest: providerCommandDigest,
        claimedEventSequence,
      };
      outcome = {
        kind: "dispatch_start_claimed",
        effectId: effect.effectId,
        fresh: true,
        startPermit: {
          dispatchPermitClaims: dispatch,
          providerRequestId,
          commandDigest: providerCommandDigest,
          claimedEventSequence,
        },
      };
      break;
    }

    case "record_external_commit": {
      const active = next.activeTurn;
      const effect = effectById(next, command.effectId);
      if (
        active === null ||
        active.activeEffectId !== command.effectId ||
        effect === undefined ||
        effect.turnId !== command.turnId
      ) {
        sessionError("NOT_FOUND", `effect ${command.effectId} is not active`);
      }
      if (
        effect.invocationId !== command.invocationId ||
        effect.requestDigest !== command.requestDigest
      ) {
        sessionError("DIGEST_MISMATCH", "effect identity or requestDigest does not match");
      }
      const dispatchAttempt = validatedInteger(
        command.dispatchAttempt,
        "dispatchAttempt",
        1,
      );
      if (
        dispatchAttempt !== effect.dispatchAttempt ||
        effect.lastDispatch?.dispatchAttempt !== dispatchAttempt
      ) {
        sessionError("STALE_DISPATCH_ATTEMPT", "external commit used a stale dispatch attempt");
      }
      if (effect.phase !== "dispatched" && effect.phase !== "blocked") {
        sessionError(
          "FAILED_PRECONDITION",
          "external commit proof requires dispatched or blocked state",
        );
      }
      effect.externalCommitId = validatedIdentifier(
        command.externalCommitId,
        "externalCommitId",
      );
      effect.resultRef = command.resultRef === null ? null : validatedIdentifier(command.resultRef, "resultRef");
      effect.phase = "externally_committed";
      if (active.status === "needs_confirmation") {
        active.status = "active";
        next.status = "running";
      }
      outcome = {
        kind: "external_commit_recorded",
        effectId: effect.effectId,
        externalCommitId: effect.externalCommitId,
      };
      break;
    }

    case "settle_effect": {
      const active = next.activeTurn;
      const effect = effectById(next, command.effectId);
      if (
        active === null ||
        active.activeEffectId !== command.effectId ||
        effect === undefined ||
        effect.turnId !== command.turnId
      ) {
        sessionError("NOT_FOUND", `effect ${command.effectId} is not active`);
      }
      if (
        effect.invocationId !== command.invocationId ||
        effect.requestDigest !== command.requestDigest
      ) {
        sessionError("DIGEST_MISMATCH", "effect identity or requestDigest does not match");
      }
      if (effect.phase === "prepared") {
        if (command.dispatchAttempt !== null) {
          sessionError(
            "STALE_DISPATCH_ATTEMPT",
            "a pre-dispatch settlement cannot carry a dispatch attempt",
          );
        }
      } else {
        const dispatchAttempt = validatedInteger(
          command.dispatchAttempt,
          "dispatchAttempt",
          1,
        );
        if (
          dispatchAttempt !== effect.dispatchAttempt ||
          effect.lastDispatch?.dispatchAttempt !== dispatchAttempt
        ) {
          sessionError("STALE_DISPATCH_ATTEMPT", "settlement used a stale dispatch attempt");
        }
      }
      if (effect.phase === "settled" || effect.phase === "blocked") {
        sessionError("FAILED_PRECONDITION", `cannot settle an effect in ${effect.phase} state`);
      }
      validatedPlainObject(command.settlement, "settlement", "INVALID_ARGUMENT");
      if (command.settlement.kind === "abandoned") {
        sessionError(
          "FAILED_PRECONDITION",
          "abandonment requires an explicit confirmation resolution",
        );
      }
      if (effect.phase === "prepared" && command.settlement.kind === "success") {
        sessionError(
          "FAILED_PRECONDITION",
          "a prepared effect cannot succeed before a dispatch permit exists",
        );
      }
      let settlement: EffectSettlement;
      let settlementFields: readonly string[];
      switch (command.settlement.kind) {
        case "success":
          settlementFields = ["kind", "result"];
          break;
        case "error":
          settlementFields = ["kind", "code", "message", "retryable"];
          break;
        case "interrupted_unknown":
          settlementFields = ["kind", "reason"];
          break;
        default:
          sessionError("INVALID_ARGUMENT", "unknown settlement kind");
      }
      for (const key of Reflect.ownKeys(command.settlement)) {
        if (typeof key !== "string" || !settlementFields.includes(key)) {
          sessionError("INVALID_ARGUMENT", `unknown field ${String(key)} on settlement`);
        }
      }
      for (const field of settlementFields) {
        if (!Object.prototype.hasOwnProperty.call(command.settlement, field)) {
          sessionError("INVALID_ARGUMENT", `missing field ${field} on settlement`);
        }
      }
      switch (command.settlement.kind) {
        case "success":
          settlement = {
            kind: "success",
            result: normalizeProtocolValue(command.settlement.result),
          };
          break;
        case "error":
          settlement = {
            kind: "error",
            code: validatedIdentifier(command.settlement.code, "settlement.code"),
            message: parseAgentError({ code: command.settlement.code, message: command.settlement.message, retryable: command.settlement.retryable }).message,
            retryable: command.settlement.retryable,
          };
          if (typeof settlement.retryable !== "boolean") {
            sessionError("INVALID_ARGUMENT", "settlement.retryable must be a boolean");
          }
          break;
        case "interrupted_unknown":
          settlement = {
            kind: "interrupted_unknown",
            reason: validatedIdentifier(command.settlement.reason, "settlement.reason"),
          };
          break;
        default:
          sessionError("INVALID_ARGUMENT", "unknown settlement kind");
      }
      assertEffectSettlement(settlement, "settlement", "INVALID_ARGUMENT");
      effect.phase = "settled";
      const storedSettlement: StoredEffectSettlement = settlement.kind === "success"
        ? { kind: "success", resultPayloadRef: await storeSessionPayload(settlement.result, ingestedPayloads) }
        : settlement;
      effect.settlement = storedSettlement;
      if (!active.abortRequested) {
        active.status = "active";
        next.status = "running";
      }
      outcome = { kind: "effect_settled", effectId: effect.effectId, settlement: storedSettlement };
      break;
    }

    case "recover_effect": {
      const active = next.activeTurn;
      const effect = effectById(next, command.effectId);
      if (
        active === null ||
        active.activeEffectId !== command.effectId ||
        effect === undefined ||
        effect.turnId !== command.turnId
      ) {
        sessionError("NOT_FOUND", `effect ${command.effectId} is not active`);
      }
      if (
        effect.invocationId !== command.invocationId ||
        effect.requestDigest !== command.requestDigest
      ) {
        sessionError("DIGEST_MISMATCH", "effect identity or requestDigest does not match");
      }
      if (effect.phase !== "dispatched") {
        sessionError("FAILED_PRECONDITION", "only an uncertain dispatched effect is recoverable");
      }
      const recoveryTime = validatedInteger(
        context?.transactionTime ?? command.transactionTime,
        context === undefined ? "transactionTime" : "host transactionTime",
        0,
      );
      // A claimed attempt is never restarted. Only after its start grace may
      // recovery leave it as unknown and continue with a new attempt.
      if (effect.lastDispatch?.start !== null && !dispatchStartGraceElapsed(effect, recoveryTime)) {
        sessionError(
          "FAILED_PRECONDITION",
          "a claimed dispatch start must be resolved through the external ledger until its start grace has elapsed",
        );
      }
      if (active.abortRequested) {
        if (effect.replayPolicy === "confirm") {
          effect.phase = "blocked";
          active.status = "needs_confirmation";
          outcome = { kind: "effect_recovered", effectId: effect.effectId, action: "blocked" };
        } else {
          effect.phase = "settled";
          effect.settlement = {
            kind: "interrupted_unknown",
            reason: "uncertain dispatch after abort is not replayed",
          };
          outcome = {
            kind: "effect_recovered",
            effectId: effect.effectId,
            action: "interrupted",
          };
        }
        break;
      }
      const transactionTime = validatedInteger(
        command.transactionTime,
        "transactionTime",
        0,
      );
      const deadline = validatedInteger(command.deadline, "deadline", 1);
      if (transactionTime >= deadline || deadline > active.leaseExpiresAt) {
        sessionError(
          "FAILED_PRECONDITION",
          "recovery requires transactionTime < deadline <= leaseExpiresAt",
        );
      }
      if (effect.replayPolicy === "safe" || effect.replayPolicy === "idempotency-key") {
        const providerRouteDigest = parseDigest(
          command.providerRouteDigest,
          "providerRouteDigest",
        );
        if (providerRouteDigest === `sha256:${"0".repeat(64)}`) {
          sessionError("INVALID_ARGUMENT", "providerRouteDigest must not be the zero digest");
        }
        effect.dispatchAttempt += 1;
        effect.lastDispatch = {
          dispatchAttempt: effect.dispatchAttempt,
          turnLeaseGeneration: active.turnLeaseGeneration,
          placementGeneration: next.placementGeneration,
          sandboxGeneration: next.sandboxGeneration,
          authorizationGeneration: next.authorizationGeneration,
          deadline,
          providerRouteDigest,
          start: null,
          providerRequestId:
            command.providerRequestId === undefined || command.providerRequestId === null
              ? null
              : validatedIdentifier(command.providerRequestId, "providerRequestId"),
        };
        const dispatchPermitClaims = parseDispatchPermitClaims({
          tenantId: effect.tenantId,
          userId: effect.userId,
          sessionId: effect.sessionId,
          turnId: effect.turnId,
          effectId: effect.effectId,
          invocationId: effect.invocationId,
          requestDigest: effect.requestDigest,
          service: effect.service,
          operation: effect.operation,
          replayPolicy: effect.replayPolicy,
          ...(effect.parentOperationId === undefined
            ? {}
            : { parentOperationId: effect.parentOperationId, ordinal: effect.ordinal }),
          dispatchAttempt: effect.dispatchAttempt,
          turnLeaseGeneration: active.turnLeaseGeneration,
          placementGeneration: next.placementGeneration,
          sandboxGeneration: next.sandboxGeneration,
          authorizationGeneration: next.authorizationGeneration,
          providerRouteDigest,
          deadline,
        });
        outcome = {
          kind: "effect_recovered",
          effectId: effect.effectId,
          action: "retry",
          dispatchPermitClaims,
        };
      } else if (effect.replayPolicy === "never") {
        effect.phase = "settled";
        effect.settlement = {
          kind: "interrupted_unknown",
          reason: "uncertain dispatch is not replayable",
        };
        outcome = {
          kind: "effect_recovered",
          effectId: effect.effectId,
          action: "interrupted",
        };
      } else {
        effect.phase = "blocked";
        active.status = "needs_confirmation";
        outcome = { kind: "effect_recovered", effectId: effect.effectId, action: "blocked" };
      }
      break;
    }

    case "resolve_confirmation": {
      const active = next.activeTurn;
      const effect = effectById(next, command.effectId);
      if (
        active === null ||
        active.activeEffectId !== command.effectId ||
        effect === undefined ||
        effect.turnId !== command.turnId
      ) {
        sessionError("NOT_FOUND", `effect ${command.effectId} is not active`);
      }
      if (
        effect.invocationId !== command.invocationId ||
        effect.requestDigest !== command.requestDigest
      ) {
        sessionError("DIGEST_MISMATCH", "effect identity or requestDigest does not match");
      }
      if (effect.phase !== "blocked" || effect.replayPolicy !== "confirm") {
        sessionError("FAILED_PRECONDITION", "effect is not awaiting confirmation");
      }
      if (command.decision === "retry") {
        if (active.abortRequested) {
          sessionError("ABORTED", "an aborted turn cannot retry a confirmed effect");
        }
        const transactionTime = validatedInteger(
          command.transactionTime,
          "transactionTime",
          0,
        );
        const deadline = validatedInteger(command.deadline, "deadline", 1);
        if (transactionTime >= deadline || deadline > active.leaseExpiresAt) {
          sessionError(
            "FAILED_PRECONDITION",
            "confirmed retry requires transactionTime < deadline <= leaseExpiresAt",
          );
        }
        if (effect.lastDispatch?.start !== null &&
          !dispatchStartGraceElapsed(effect, context?.transactionTime ?? transactionTime)) {
          sessionError("FAILED_PRECONDITION", "a claimed dispatch attempt cannot be retried before its start grace has elapsed");
        }
        const providerRouteDigest = parseDigest(
          command.providerRouteDigest,
          "providerRouteDigest",
        );
        if (providerRouteDigest === `sha256:${"0".repeat(64)}`) {
          sessionError("INVALID_ARGUMENT", "providerRouteDigest must not be the zero digest");
        }
        effect.phase = "dispatched";
        effect.dispatchAttempt += 1;
        active.status = "active";
        next.status = "running";
        effect.lastDispatch = {
          dispatchAttempt: effect.dispatchAttempt,
          turnLeaseGeneration: active.turnLeaseGeneration,
          placementGeneration: next.placementGeneration,
          sandboxGeneration: next.sandboxGeneration,
          authorizationGeneration: next.authorizationGeneration,
          deadline,
          providerRouteDigest,
          start: null,
          providerRequestId:
            command.providerRequestId === undefined || command.providerRequestId === null
              ? null
              : validatedIdentifier(command.providerRequestId, "providerRequestId"),
        };
        const dispatchPermitClaims = parseDispatchPermitClaims({
          tenantId: effect.tenantId,
          userId: effect.userId,
          sessionId: effect.sessionId,
          turnId: effect.turnId,
          effectId: effect.effectId,
          invocationId: effect.invocationId,
          requestDigest: effect.requestDigest,
          service: effect.service,
          operation: effect.operation,
          replayPolicy: effect.replayPolicy,
          ...(effect.parentOperationId === undefined
            ? {}
            : { parentOperationId: effect.parentOperationId, ordinal: effect.ordinal }),
          dispatchAttempt: effect.dispatchAttempt,
          turnLeaseGeneration: active.turnLeaseGeneration,
          placementGeneration: next.placementGeneration,
          sandboxGeneration: next.sandboxGeneration,
          authorizationGeneration: next.authorizationGeneration,
          providerRouteDigest,
          deadline,
        });
        outcome = {
          kind: "confirmation_resolved",
          effectId: effect.effectId,
          decision: "retry",
          dispatchPermitClaims,
        };
      } else if (command.decision === "abandon") {
        if (command.transactionTime !== null || command.deadline !== null) {
          sessionError(
            "INVALID_ARGUMENT",
            "abandon must not carry dispatch transaction time or deadline",
          );
        }
        effect.phase = "settled";
        effect.settlement = {
          kind: "abandoned",
          reason: "explicitly abandoned after confirmation",
        };
        active.status = "active";
        next.status = "running";
        outcome = {
          kind: "confirmation_resolved",
          effectId: effect.effectId,
          decision: "abandon",
        };
      } else {
        sessionError("INVALID_ARGUMENT", "unknown confirmation decision");
      }
      break;
    }

    case "request_abort": {
      const active = next.activeTurn;
      if (active === null || active.turnId !== command.turnId) {
        sessionError("NOT_FOUND", `turn ${command.turnId} is not active`);
      }
      const abortReason = validatedIdentifier(command.reason, "abort reason");
      const transactionTime = validatedInteger(command.transactionTime, "transactionTime", 0);
      if (active.abortRequested) {
        // The first request is the audited abort cause; a later one must not replace it.
        sessionError("FAILED_PRECONDITION", "abort was already requested");
      }
      active.abortRequested = true;
      active.abortReason = abortReason;
      if (active.activeEffectId === null) {
        const abortedTurnId = active.turnId;
        next.terminalTurns.push({
          turnId: active.turnId,
          sequence: active.sequence,
          ...storedInput(active),
          inputDigest: active.inputDigest,
          finalCheckpoint: active.checkpoint,
          turnLeaseGeneration: active.turnLeaseGeneration,
          leaseExpiresAt: active.leaseExpiresAt,
          status: "aborted",
          abortRequested: true,
          abortReason,
          result: null,
          error: null,
        });
        next.latestSettledTurn = abortedTurnId;
        next.activeTurn = null;
        next.status = "ready";
        // Promotion expiry of queued turns is evaluated against trusted host time.
        turnPromotionTime = context?.transactionTime ?? transactionTime;
        outcome = { kind: "abort_requested", turnId: abortedTurnId, status: "aborted" };
      } else {
        outcome = {
          kind: "abort_requested",
          turnId: active.turnId,
          status: active.status,
        };
      }
      break;
    }

    case "cancel_queued_turn": {
      const turnId = validatedIdentifier(command.turnId, "turnId");
      const reason = validatedIdentifier(command.reason, "cancel reason");
      validatedInteger(command.transactionTime, "transactionTime", 0);
      const queued = next.queuedTurns.find((turn) => turn.turnId === turnId);
      if (queued === undefined) sessionError("NOT_FOUND", `turn ${turnId} is not queued`);
      // As for an active turn, the first request is the audited cause.
      if (queued.cancelReason !== undefined) sessionError("FAILED_PRECONDITION", "abort was already requested");
      queued.cancelReason = reason;
      outcome = { kind: "queued_turn_cancelled", turnId };
      break;
    }

    case "finalize_abort": {
      const active = next.activeTurn;
      if (active === null || active.turnId !== command.turnId) {
        sessionError("NOT_FOUND", `turn ${command.turnId} is not active`);
      }
      if (!active.abortRequested) {
        sessionError("FAILED_PRECONDITION", "abort was not requested");
      }
      if (active.abortReason === null) {
        sessionError("FAILED_PRECONDITION", "abort reason is missing");
      }
      const transactionTime = validatedInteger(command.transactionTime, "transactionTime", 0);
      if (active.activeEffectId !== null) {
        const effect = effectById(next, active.activeEffectId);
        if (effect === undefined || effect.phase !== "settled") {
          sessionError("FAILED_PRECONDITION", "active effect is not safely settled");
        }
        if (effect.consumedAtCheckpointSequence !== null || effect.consumedByAbort) {
          sessionError("FAILED_PRECONDITION", "effect settlement was already consumed");
        }
        effect.consumedByAbort = true;
        active.activeEffectId = null;
      }
      const abortedTurnId = active.turnId;
      next.terminalTurns.push({
        turnId: active.turnId,
        sequence: active.sequence,
        ...storedInput(active),
        inputDigest: active.inputDigest,
        finalCheckpoint: active.checkpoint,
        turnLeaseGeneration: active.turnLeaseGeneration,
        leaseExpiresAt: active.leaseExpiresAt,
        status: "aborted",
        abortRequested: true,
        abortReason: active.abortReason,
        result: null,
        error: null,
      });
      next.latestSettledTurn = abortedTurnId;
      next.activeTurn = null;
      next.status = "ready";
      // Promotion expiry of queued turns is evaluated against trusted host time.
      turnPromotionTime = context?.transactionTime ?? transactionTime;
      outcome = { kind: "abort_finalized", turnId: abortedTurnId, status: "aborted" };
      break;
    }

    case "rotate_turn_lease": {
      const active = next.activeTurn;
      if (active === null || active.turnId !== command.turnId) {
        sessionError("NOT_FOUND", `turn ${command.turnId} is not active`);
      }
      const transactionTime = validatedInteger(command.transactionTime, "transactionTime", 0);
      const nextTurnLeaseGeneration = validatedInteger(
        command.nextTurnLeaseGeneration,
        "nextTurnLeaseGeneration",
        1,
      );
      if (nextTurnLeaseGeneration !== active.turnLeaseGeneration + 1) {
        sessionError(
          "FAILED_PRECONDITION",
          "nextTurnLeaseGeneration must increment by exactly one",
        );
      }
      const nextLeaseExpiresAt = validatedInteger(
        command.nextLeaseExpiresAt,
        "nextLeaseExpiresAt",
        1,
      );
      // Renewing a lease is a new grant of authority: the rotated lease must
      // expire in the future relative to trusted host time.
      const verificationTime = context?.transactionTime ?? transactionTime;
      if (nextLeaseExpiresAt <= verificationTime) {
        sessionError("FAILED_PRECONDITION", "the rotated turn lease must expire in the future");
      }
      // A rotation hands the lease on under the same rules as a renewal: it
      // does not revive an expired lease, does not grant an aborting turn new
      // authority, and stays within one trusted TTL of host time.
      if (verificationTime >= active.leaseExpiresAt) {
        sessionError("FAILED_PRECONDITION", "turn lease has expired");
      }
      if (active.abortRequested) {
        sessionError("FAILED_PRECONDITION", "turn abort blocks a lease rotation");
      }
      const policy = context?.turnLeasePolicy;
      if (policy !== undefined && nextLeaseExpiresAt > verificationTime + policy.turnLeaseTTLms) {
        sessionError("FAILED_PRECONDITION", "the rotated turn lease exceeds the trusted lease TTL");
      }
      if (active.wallClockDeadline !== undefined && nextLeaseExpiresAt > active.wallClockDeadline) {
        sessionError("FAILED_PRECONDITION", "the rotated turn lease exceeds the turn wall-clock deadline");
      }
      active.turnLeaseGeneration = nextTurnLeaseGeneration;
      active.leaseExpiresAt = nextLeaseExpiresAt;
      outcome = {
        kind: "turn_lease_rotated",
        turnId: active.turnId,
        turnLeaseGeneration: nextTurnLeaseGeneration,
        leaseExpiresAt: nextLeaseExpiresAt,
      };
      break;
    }

    case "stage_runtime_revision": {
      const candidateRevision = parseDigest(
        command.candidateRevision,
        "candidateRevision",
      );
      if (next.runtimePointer.candidateRevision !== null) {
        sessionError("CONFLICT", "a runtime revision candidate is already staged");
      }
      if (
        candidateRevision === next.runtimePointer.activeRevision ||
        candidateRevision === next.runtimePointer.previousRevision
      ) {
        sessionError(
          "FAILED_PRECONDITION",
          "a runtime revision candidate must not alias an existing pointer",
        );
      }
      next.runtimePointer.candidateRevision = candidateRevision;
      outcome = {
        kind: "runtime_revision_staged",
        activeRevision: next.runtimePointer.activeRevision,
        candidateRevision,
        switchGeneration: next.runtimePointer.switchGeneration,
      };
      break;
    }

    case "discard_runtime_candidate": {
      const expectedCandidateRevision = parseDigest(
        command.expectedCandidateRevision,
        "expectedCandidateRevision",
      );
      const failureReceiptDigest = parseDigest(
        command.failureReceiptDigest,
        "failureReceiptDigest",
      );
      if (next.runtimePointer.candidateRevision !== expectedCandidateRevision) {
        sessionError("CONFLICT", "runtime revision candidate CAS failed");
      }
      next.runtimePointer.candidateRevision = null;
      outcome = {
        kind: "runtime_candidate_discarded",
        activeRevision: next.runtimePointer.activeRevision,
        candidateRevision: expectedCandidateRevision,
        switchGeneration: next.runtimePointer.switchGeneration,
        failureReceiptDigest,
      };
      break;
    }

    case "activate_runtime_revision": {
      const expectedActiveRevision = parseDigest(
        command.expectedActiveRevision,
        "expectedActiveRevision",
      );
      const expectedCandidateRevision = parseDigest(
        command.expectedCandidateRevision,
        "expectedCandidateRevision",
      );
      const expectedSwitchGeneration = validatedInteger(
        command.expectedSwitchGeneration,
        "expectedSwitchGeneration",
        1,
      );
      const healthReceiptDigest = parseDigest(
        command.healthReceiptDigest,
        "healthReceiptDigest",
      );
      const migrationReceiptDigest = parseDigest(
        command.migrationReceiptDigest,
        "migrationReceiptDigest",
      );
      if (
        next.runtimePointer.activeRevision !== expectedActiveRevision ||
        next.runtimePointer.candidateRevision !== expectedCandidateRevision ||
        next.runtimePointer.switchGeneration !== expectedSwitchGeneration
      ) {
        sessionError("CONFLICT", "runtime revision activation CAS failed");
      }
      if (next.activeTurn !== null || next.queuedTurns.length !== 0) {
        sessionError(
          "FAILED_PRECONDITION",
          "runtime revision activation requires all admitted turns to drain",
        );
      }
      if (next.runtimePointer.switchGeneration === Number.MAX_SAFE_INTEGER) {
        sessionError(
          "FAILED_PRECONDITION",
          "runtime revision switchGeneration cannot be incremented safely",
        );
      }
      const previousRevision = next.runtimePointer.activeRevision;
      next.runtimePointer.activeRevision = expectedCandidateRevision;
      next.runtimePointer.candidateRevision = null;
      next.runtimePointer.previousRevision = previousRevision;
      next.runtimePointer.switchGeneration += 1;
      next.runtimeRevisionDigest = expectedCandidateRevision;
      outcome = {
        kind: "runtime_revision_activated",
        activeRevision: expectedCandidateRevision,
        previousRevision,
        switchGeneration: next.runtimePointer.switchGeneration,
        healthReceiptDigest,
        migrationReceiptDigest,
      };
      break;
    }

    case "rollback_runtime_revision": {
      const expectedActiveRevision = parseDigest(
        command.expectedActiveRevision,
        "expectedActiveRevision",
      );
      const expectedPreviousRevision = parseDigest(
        command.expectedPreviousRevision,
        "expectedPreviousRevision",
      );
      const expectedSwitchGeneration = validatedInteger(
        command.expectedSwitchGeneration,
        "expectedSwitchGeneration",
        1,
      );
      const failureReceiptDigest = parseDigest(
        command.failureReceiptDigest,
        "failureReceiptDigest",
      );
      if (
        next.runtimePointer.activeRevision !== expectedActiveRevision ||
        next.runtimePointer.previousRevision !== expectedPreviousRevision ||
        next.runtimePointer.switchGeneration !== expectedSwitchGeneration
      ) {
        sessionError("CONFLICT", "runtime revision rollback CAS failed");
      }
      if (next.runtimePointer.candidateRevision !== null) {
        sessionError(
          "FAILED_PRECONDITION",
          "a staged runtime revision candidate must be discarded before rollback",
        );
      }
      if (next.activeTurn !== null || next.queuedTurns.length !== 0) {
        sessionError(
          "FAILED_PRECONDITION",
          "runtime revision rollback requires all admitted turns to drain",
        );
      }
      if (next.runtimePointer.switchGeneration === Number.MAX_SAFE_INTEGER) {
        sessionError(
          "FAILED_PRECONDITION",
          "runtime revision switchGeneration cannot be incremented safely",
        );
      }
      next.runtimePointer.activeRevision = expectedPreviousRevision;
      next.runtimePointer.previousRevision = expectedActiveRevision;
      next.runtimePointer.switchGeneration += 1;
      next.runtimeRevisionDigest = expectedPreviousRevision;
      outcome = {
        kind: "runtime_revision_rolled_back",
        activeRevision: expectedPreviousRevision,
        previousRevision: expectedActiveRevision,
        switchGeneration: next.runtimePointer.switchGeneration,
        failureReceiptDigest,
      };
      break;
    }

    case "rotate_generations": {
      const placementGeneration = validatedInteger(
        command.nextPlacementGeneration,
        "nextPlacementGeneration",
        next.placementGeneration,
      );
      const sandboxGeneration = validatedInteger(
        command.nextSandboxGeneration,
        "nextSandboxGeneration",
        next.sandboxGeneration,
      );
      const authorizationGeneration = validatedInteger(
        command.nextAuthorizationGeneration,
        "nextAuthorizationGeneration",
        next.authorizationGeneration,
      );
      const emergencyOverlayDigest = parseDigest(
        command.nextEmergencyOverlayDigest,
        "nextEmergencyOverlayDigest",
      );
      if (
        authorizationGeneration === next.authorizationGeneration &&
        emergencyOverlayDigest !== next.emergencyOverlayDigest
      ) {
        sessionError(
          "FAILED_PRECONDITION",
          "emergency overlay may change only with authorization generation",
        );
      }
      if (
        placementGeneration === next.placementGeneration &&
        sandboxGeneration === next.sandboxGeneration &&
        authorizationGeneration === next.authorizationGeneration
      ) {
        sessionError("FAILED_PRECONDITION", "at least one generation must increase");
      }
      next.placementGeneration = placementGeneration;
      next.sandboxGeneration = sandboxGeneration;
      next.authorizationGeneration = authorizationGeneration;
      next.emergencyOverlayDigest = emergencyOverlayDigest;
      outcome = {
        kind: "generations_rotated",
        placementGeneration,
        sandboxGeneration,
        authorizationGeneration,
        emergencyOverlayDigest,
      };
      break;
    }
  }

  if (turnPromotionTime !== null) {
    while (next.queuedTurns.length > 0) {
      const queued = next.queuedTurns.shift();
      if (queued === undefined) {
        sessionError("FAILED_PRECONDITION", "queued turn disappeared during promotion");
      }
      // Under a trusted lease policy the lease is granted at activation, so the
      // admission lease never expires a waiting turn; only its holder renews it.
      const policy = context?.turnLeasePolicy;
      const skipReason = queued.cancelReason ??
        (policy === undefined && queued.leaseExpiresAt <= turnPromotionTime ? "turn lease expired before activation" : undefined);
      if (skipReason !== undefined) {
        next.terminalTurns.push({
          turnId: queued.turnId,
          sequence: queued.sequence,
          ...storedInput(queued),
          inputDigest: queued.inputDigest,
          finalCheckpoint: queued.checkpoint,
          turnLeaseGeneration: queued.turnLeaseGeneration,
          leaseExpiresAt: queued.leaseExpiresAt,
          status: "aborted",
          abortRequested: true,
          abortReason: skipReason,
          result: null,
          error: null,
        });
        next.latestSettledTurn = queued.turnId;
        continue;
      }
      const { cancelReason: _cancelReason, ...activated } = queued;
      const wallClockDeadline = policy === undefined ? undefined : turnPromotionTime + policy.maxTurnWallClockMs;
      next.activeTurn = {
        ...activated,
        ...(policy === undefined || wallClockDeadline === undefined ? {} : {
          leaseExpiresAt: Math.min(turnPromotionTime + policy.turnLeaseTTLms, wallClockDeadline), wallClockDeadline,
        }),
        status: "active",
        abortRequested: false,
        abortReason: null,
        activeEffectId: null,
      };
      next.status = "running";
      break;
    }
  }

  const publiclyAdmittedTurnIds = new Set(
    next.turnAdmissionReceipts.map((receipt) => receipt.turnId),
  );
  for (const effect of next.effects.slice(state.effects.length)) {
    if (!publiclyAdmittedTurnIds.has(effect.turnId)) {
      continue;
    }
    const turnIndex = next.knownTurnIds.indexOf(effect.turnId);
    const turnSequence = turnIndex + (next.history?.turnThrough ?? 0);
    if (turnIndex < 0) {
      sessionError("FAILED_PRECONDITION", "prepared effect turn is not known");
    }
    appendPublicEvent({
      type: effect.service === "model" ? "model.effect.prepared" : "tool.effect.prepared",
      turnId: effect.turnId,
      turnSequence,
      effectId: effect.effectId,
      invocationId: effect.invocationId,
      service: effect.service,
      operation: effect.operation,
    });
  }
  const previousEffectsById = new Map(
    state.effects.map((effect) => [effect.effectId, effect] as const),
  );
  for (const effect of next.effects) {
    if (!publiclyAdmittedTurnIds.has(effect.turnId)) {
      continue;
    }
    const previousEffect = previousEffectsById.get(effect.effectId);
    if (previousEffect === undefined || previousEffect.phase === effect.phase) {
      continue;
    }
    const turnIndex = next.knownTurnIds.indexOf(effect.turnId);
    const turnSequence = turnIndex + (next.history?.turnThrough ?? 0);
    if (turnIndex < 0) {
      sessionError("FAILED_PRECONDITION", "transitioned effect turn is not known");
    }
    if (effect.phase === "externally_committed" && effect.service !== "model") {
      if (effect.externalCommitId === null) {
        sessionError("FAILED_PRECONDITION", "external commit transition lacks proof");
      }
      appendPublicEvent({
        type: "tool.externally_committed",
        turnId: effect.turnId,
        turnSequence,
        effectId: effect.effectId,
        invocationId: effect.invocationId,
        service: effect.service,
        operation: effect.operation,
        externalCommitId: effect.externalCommitId,
        resultRef: effect.resultRef,
      });
    } else if (effect.phase === "settled") {
      if (effect.settlement === null) {
        sessionError("FAILED_PRECONDITION", "settled effect transition lacks settlement");
      }
      appendPublicEvent({
        type: effect.service === "model" ? "model.settled" : "tool.settled",
        turnId: effect.turnId,
        turnSequence,
        effectId: effect.effectId,
        invocationId: effect.invocationId,
        service: effect.service,
        operation: effect.operation,
        settlementKind: effect.settlement.kind,
      });
    }
  }
  if (
    next.activeTurn?.status === "needs_confirmation" &&
    publiclyAdmittedTurnIds.has(next.activeTurn.turnId) &&
    (state.activeTurn?.turnId !== next.activeTurn.turnId ||
      state.activeTurn.status !== "needs_confirmation")
  ) {
    const effect =
      next.activeTurn.activeEffectId === null
        ? undefined
        : effectById(next, next.activeTurn.activeEffectId);
    if (effect === undefined) {
      sessionError("FAILED_PRECONDITION", "confirmation transition lacks an active effect");
    }
    appendPublicEvent({
      type: "turn.needs_confirmation",
      turnId: next.activeTurn.turnId,
      turnSequence: next.activeTurn.sequence,
      effectId: effect.effectId,
      invocationId: effect.invocationId,
      service: effect.service,
      operation: effect.operation,
    });
  }
  for (const turn of next.terminalTurns.slice(state.terminalTurns.length)) {
    if (!publiclyAdmittedTurnIds.has(turn.turnId)) {
      continue;
    }
    appendPublicEvent({
      type:
        turn.status === "completed"
          ? "turn.completed"
          : turn.status === "failed"
            ? "turn.failed"
            : "turn.aborted",
      turnId: turn.turnId,
      turnSequence: turn.sequence,
    });
  }

  assertSessionCommandOutcome(outcome, "command outcome", "FAILED_PRECONDITION");
  next.eventSequence += 1;
  next.commandReceipts.push({
    commandId: command.commandId,
    commandDigest,
    committedEventSequence: next.eventSequence,
    outcome: structuredClone(outcome),
  });
  // A command that only queues or cancels a waiting turn leaves the active turn
  // exactly where its engine grant found it. The grant is bound to the event
  // sequence to detect a change to that turn, so it moves with this command
  // instead of being dropped as stale.
  const engineGrant = next.broker?.engineGrant;
  if (engineGrant !== null && engineGrant !== undefined && engineGrant.expectedEventSequence === state.eventSequence &&
    (outcome.kind === "queued_turn_cancelled" || (outcome.kind === "turn_enqueued" && !outcome.activated))) {
    engineGrant.expectedEventSequence = next.eventSequence;
  }
  reconcileSessionBrokerState(next);
  if (brokerFinalize !== undefined) await brokerFinalize(next, outcome, ingestedPayloads);
  const beforeCompactionReferences = sessionReferencedBlobDigests(next);
  let archiveDelta: SessionArchiveDelta | undefined;
  if (context?.history !== undefined) {
    const compacted = compactSessionHistory(next, context.historyMaxRecords ?? SESSION_HISTORY_MAX_RECORDS);
    if (Object.values(compacted.archive).some((records) => records.length > 0)) {
      next = compacted.state;
      archiveDelta = compacted.archive;
    }
  }
  await validateSessionState(next);
  // A turn queued behind a live turn must not take the capacity that turn
  // needs for its next steps: the queue drains only when it finishes.
  assertSessionCapacity(state, next, outcome.kind === "turn_enqueued" && !outcome.activated &&
    next.activeTurn !== null && !next.activeTurn.abortRequested ? SESSION_ACTIVE_TURN_PROGRESS_RESERVE_UNITS : 0);
  // Archive ownership is persisted by the host before hot references are pruned.
  // Include new payloads even if this same transition moves them into history.
  const referencedBlobs = sessionReferencedBlobDigests(next);
  const previouslyReferenced = new Set(sessionReferencedBlobDigests(state));
  const blobs = new Map<Digest, Uint8Array>();
  for (const digest of beforeCompactionReferences) {
    if (previouslyReferenced.has(digest)) {
      continue;
    }
    const bytes = ingestedPayloads.get(digest);
    if (bytes === undefined) {
      sessionError(
        "FAILED_PRECONDITION",
        `state references payload ${digest} whose bytes this command did not ingest`,
      );
    }
    blobs.set(digest, bytes);
  }
  return { state: next, outcome, commandDigest, replayed: false, blobs, referencedBlobs, ...(archiveDelta === undefined ? {} : { archiveDelta }) };
}
