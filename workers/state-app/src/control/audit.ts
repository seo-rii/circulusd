import {
  ProtocolValidationError,
  digestStructuredValue,
  type Digest,
} from "@circulusd/protocol-types";

import { isCanonicalPrimeOrderEd25519PublicKey } from "./ed25519-key.ts";
import { controlError, type ControlAggregateErrorCode } from "./errors.ts";
import {
  AUDIT_APPEND_MAX_STATE_BYTES,
  AUDIT_EVENT_MAX_BYTES,
  AUDIT_PRUNE_MAX_ENTRIES,
  AUDIT_STATE_MAX_BYTES,
  assertEncodedSize,
  semanticCommandDigest,
  validatedAuthority,
  validatedBoundedValue,
  validatedDataRecord,
  validatedDigest,
  validatedExactFields,
  validatedIdentifier,
  validatedInteger,
} from "./validation.ts";
import {
  CONTROL_STATE_SCHEMA_VERSION,
  type ApplyAuditCommandResult,
  type AuditAggregateState,
  type AuditCheckpointAttestation,
  type AuditCommand,
  type AuditCommandOutcome,
  type AuditCorrelation,
  type AuditEntry,
  type AuditEventInput,
  type AuditReadResult,
  type AuditRetentionBase,
  type ControlAuthoritySnapshot,
  type ControlCommandReceipt,
  type CreateAuditStateInput,
} from "./types.ts";

export const AUDIT_GENESIS_HASH = `sha256:${"0".repeat(64)}` as Digest;

/** Event types of the entries the cell writes for its own retention commands. */
export const AUDIT_CHECKPOINT_EVENT_TYPE = "audit.checkpoint";
export const AUDIT_PRUNE_EVENT_TYPE = "audit.prune";
/** Ordinary appends may not use this event type prefix. */
const AUDIT_RESERVED_EVENT_TYPE_PREFIX = "audit.";
const ED25519_PUBLIC_KEY_BYTES = 32;
const ED25519_SIGNATURE_BYTES = 64;

const AUDIT_STATE_FIELDS = [
  "schemaVersion",
  "tenantId",
  "sequence",
  "headHash",
  "retention",
  "entries",
  "commandReceipts",
] as const;

const AUDIT_EVENT_FIELDS = [
  "timestamp",
  "actorUserId",
  "eventType",
  "result",
  "correlation",
  "metadata",
] as const;

const AUDIT_CORRELATION_FIELDS = [
  "userId",
  "sessionId",
  "turnId",
  "effectId",
  "runtimeRevision",
  "workspaceId",
  "agentShardId",
  "placementGeneration",
  "executionBackend",
  "executionEnvironmentRevision",
  "sandboxId",
  "sandboxGeneration",
  "invocationId",
] as const;

function validatedAuditEvent(
  value: unknown,
  field: string,
  maximumTimestamp: number | null,
): AuditEventInput {
  const record = validatedExactFields(value, AUDIT_EVENT_FIELDS, [], field);
  const timestamp = validatedInteger(record.timestamp, `${field}.timestamp`, 0);
  if (maximumTimestamp !== null && timestamp > maximumTimestamp) {
    controlError("FAILED_PRECONDITION", "audit event timestamp is in the future");
  }
  const result = record.result;
  if (
    result !== "success" &&
    result !== "failure" &&
    result !== "denied" &&
    result !== "unknown"
  ) {
    controlError("INVALID_ARGUMENT", `${field}.result is invalid`);
  }
  const metadata = validatedBoundedValue(
    record.metadata,
    `${field}.metadata`,
    AUDIT_EVENT_MAX_BYTES,
  );
  const pendingMetadata = [metadata];
  const forbiddenMetadataField =
    /(secret|authority|capability|prompt|response|filecontent|stdin|stdout)/iu;
  while (pendingMetadata.length > 0) {
    const current = pendingMetadata.pop();
    if (current === undefined || current === null || typeof current !== "object") {
      continue;
    }
    if (current instanceof Uint8Array) {
      continue;
    }
    if (Array.isArray(current)) {
      pendingMetadata.push(...current);
      continue;
    }
    for (const [key, entry] of Object.entries(current)) {
      if (forbiddenMetadataField.test(key.replace(/[_.-]/gu, ""))) {
        controlError("INVALID_ARGUMENT", `audit metadata field ${key} is forbidden`);
      }
      pendingMetadata.push(entry);
    }
  }
  const correlationField = `${field}.correlation`;
  const correlation = validatedExactFields(
    record.correlation,
    AUDIT_CORRELATION_FIELDS,
    [],
    correlationField,
  );
  const executionBackend = correlation.executionBackend;
  if (
    executionBackend !== null &&
    executionBackend !== "nsjail" &&
    executionBackend !== "docker" &&
    executionBackend !== "firecracker"
  ) {
    controlError(
      "INVALID_ARGUMENT",
      `${correlationField}.executionBackend is not a supported backend`,
    );
  }
  const event: AuditEventInput = {
    timestamp,
    actorUserId: validatedIdentifier(record.actorUserId, `${field}.actorUserId`),
    eventType: validatedIdentifier(record.eventType, `${field}.eventType`),
    result,
    correlation: {
      userId:
        correlation.userId === null
          ? null
          : validatedIdentifier(correlation.userId, `${correlationField}.userId`),
      sessionId:
        correlation.sessionId === null
          ? null
          : validatedIdentifier(correlation.sessionId, `${correlationField}.sessionId`),
      turnId:
        correlation.turnId === null
          ? null
          : validatedIdentifier(correlation.turnId, `${correlationField}.turnId`),
      effectId:
        correlation.effectId === null
          ? null
          : validatedIdentifier(correlation.effectId, `${correlationField}.effectId`),
      runtimeRevision:
        correlation.runtimeRevision === null
          ? null
          : validatedIdentifier(
              correlation.runtimeRevision,
              `${correlationField}.runtimeRevision`,
            ),
      workspaceId:
        correlation.workspaceId === null
          ? null
          : validatedIdentifier(correlation.workspaceId, `${correlationField}.workspaceId`),
      agentShardId:
        correlation.agentShardId === null
          ? null
          : validatedIdentifier(correlation.agentShardId, `${correlationField}.agentShardId`),
      placementGeneration:
        correlation.placementGeneration === null
          ? null
          : validatedInteger(
              correlation.placementGeneration,
              `${correlationField}.placementGeneration`,
              1,
            ),
      executionBackend,
      executionEnvironmentRevision:
        correlation.executionEnvironmentRevision === null
          ? null
          : validatedIdentifier(
              correlation.executionEnvironmentRevision,
              `${correlationField}.executionEnvironmentRevision`,
            ),
      sandboxId:
        correlation.sandboxId === null
          ? null
          : validatedIdentifier(correlation.sandboxId, `${correlationField}.sandboxId`),
      sandboxGeneration:
        correlation.sandboxGeneration === null
          ? null
          : validatedInteger(
              correlation.sandboxGeneration,
              `${correlationField}.sandboxGeneration`,
              1,
            ),
      invocationId:
        correlation.invocationId === null
          ? null
          : validatedIdentifier(correlation.invocationId, `${correlationField}.invocationId`),
    },
    metadata,
  };
  assertEncodedSize(event, field, AUDIT_EVENT_MAX_BYTES, "RESOURCE_EXHAUSTED");
  return event;
}

async function auditEntryHash(
  tenantId: string,
  sequence: number,
  previousHash: Digest,
  commandId: string,
  commandDigest: Digest,
  event: AuditEventInput,
): Promise<Digest> {
  try {
    return await digestStructuredValue("circulusd.audit-entry", 1, {
      tenantId,
      sequence,
      previousHash,
      commandId,
      commandDigest,
      event,
    });
  } catch (error) {
    if (error instanceof ProtocolValidationError) {
      controlError("INVALID_ARGUMENT", `audit entry cannot be hashed: ${error.message}`);
    }
    throw error;
  }
}


const NULL_CORRELATION: AuditCorrelation = Object.freeze({
  userId: null,
  sessionId: null,
  turnId: null,
  effectId: null,
  runtimeRevision: null,
  workspaceId: null,
  agentShardId: null,
  placementGeneration: null,
  executionBackend: null,
  executionEnvironmentRevision: null,
  sandboxId: null,
  sandboxGeneration: null,
  invocationId: null,
});

export const AUDIT_GENESIS_RETENTION: AuditRetentionBase = Object.freeze({
  throughSequence: 0,
  throughHash: AUDIT_GENESIS_HASH,
});

function hexBytes(hex: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

/**
 * The 32 bytes a checkpoint signer signs with Ed25519: the raw SHA-256 of the
 * canonical checkpoint claims. The domain differs from the credential-audit
 * checkpoints of internal/auditcheckpoint, so one signer key can serve both
 * streams without a signature for one being valid for the other.
 */
export async function auditCheckpointSigningMessage(
  tenantId: string,
  throughSequence: number,
  throughHash: Digest,
  keyId: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const digest = await digestStructuredValue("circulusd.state-app.audit-checkpoint", 1, {
    tenantId,
    throughSequence,
    throughHash,
    keyId,
  });
  return hexBytes(digest.slice("sha256:".length));
}

function validatedBytes(
  value: unknown,
  field: string,
  length: number,
  errorCode: ControlAggregateErrorCode,
): Uint8Array {
  if (!(value instanceof Uint8Array) || value.byteLength !== length) {
    controlError(errorCode, `${field} must be ${length} bytes`);
  }
  return value;
}

function validatedCheckpointAttestation(
  value: unknown,
  field: string,
  errorCode: ControlAggregateErrorCode,
): AuditCheckpointAttestation {
  const record = validatedExactFields(
    value,
    ["throughSequence", "throughHash", "keyId", "publicKey", "signature"],
    [],
    field,
    errorCode,
  );
  return {
    throughSequence: validatedInteger(record.throughSequence, `${field}.throughSequence`, 1),
    throughHash: validatedDigest(record.throughHash, `${field}.throughHash`),
    keyId: validatedIdentifier(record.keyId, `${field}.keyId`),
    publicKey: Uint8Array.from(
      validatedBytes(record.publicKey, `${field}.publicKey`, ED25519_PUBLIC_KEY_BYTES, errorCode),
    ),
    signature: Uint8Array.from(
      validatedBytes(record.signature, `${field}.signature`, ED25519_SIGNATURE_BYTES, errorCode),
    ),
  };
}

export interface AuditCheckpointTrustedKey {
  readonly keyId: string;
  readonly publicKey: Uint8Array;
}

/** The checkpoint signer keys the trusted host configured; empty when none. */
export type AuditCheckpointTrust = readonly AuditCheckpointTrustedKey[];

export const AUDIT_CHECKPOINT_TRUST_MAX_KEYS = 8;
const CHECKPOINT_KEY_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/u;

function hexDecodedKey(value: unknown): Uint8Array {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/u.test(value)) {
    throw new Error("publicKeyHex is not 32 bytes of lowercase hex");
  }
  return hexBytes(value);
}

/**
 * Parses the trusted host binding that pins the checkpoint signer keys:
 * {"keys":[{"keyId":"...","publicKeyHex":"..."}]}, as an object or its JSON
 * text, where publicKeyHex is 32 bytes of lowercase hex. Absent means no key
 * is trusted. Each key must be a canonical prime-order Ed25519 point, and key
 * IDs and keys must be unique.
 */
export function auditCheckpointTrustPolicy(value: unknown): AuditCheckpointTrust {
  if (value === undefined) {
    return Object.freeze([]);
  }
  try {
    const record = validatedExactFields(
      typeof value === "string" ? JSON.parse(value) : value,
      ["keys"],
      [],
      "audit checkpoint keys",
    );
    if (
      !Array.isArray(record.keys) ||
      record.keys.length < 1 ||
      record.keys.length > AUDIT_CHECKPOINT_TRUST_MAX_KEYS
    ) {
      throw new Error("keys must hold 1 to 8 entries");
    }
    const keyIds = new Set<string>();
    const keys = new Set<string>();
    const trusted: AuditCheckpointTrustedKey[] = [];
    for (const candidate of record.keys as unknown[]) {
      const entry = validatedExactFields(
        candidate,
        ["keyId", "publicKeyHex"],
        [],
        "audit checkpoint key",
      );
      const keyId = entry.keyId;
      if (typeof keyId !== "string" || !CHECKPOINT_KEY_ID_PATTERN.test(keyId)) {
        throw new Error("keyId is invalid");
      }
      const publicKey = hexDecodedKey(entry.publicKeyHex);
      if (!isCanonicalPrimeOrderEd25519PublicKey(publicKey)) {
        throw new Error("publicKeyHex is not a canonical prime-order Ed25519 key");
      }
      const publicKeyHex = entry.publicKeyHex as string;
      if (keyIds.has(keyId) || keys.has(publicKeyHex)) {
        throw new Error("checkpoint key IDs and keys must be unique");
      }
      keyIds.add(keyId);
      keys.add(publicKeyHex);
      trusted.push(Object.freeze({ keyId, publicKey }));
    }
    return Object.freeze(trusted);
  } catch {
    controlError("FAILED_PRECONDITION", "trusted audit checkpoint keys are invalid");
  }
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.byteLength === right.byteLength &&
    left.every((byte, index) => byte === right[index]);
}

function assertCheckpointTrustConfigured(trust: AuditCheckpointTrust): void {
  if (trust.length === 0) {
    controlError(
      "FAILED_PRECONDITION",
      "no trusted audit checkpoint key is configured; checkpoints and prunes are disabled",
    );
  }
}

/**
 * Checks that a pinned key signed the checkpoint. The key the checkpoint
 * names must be one of the trusted keys, byte for byte; a caller's own key is
 * never enough.
 */
async function verifyTrustedCheckpoint(
  tenantId: string,
  checkpoint: AuditCheckpointAttestation,
  trust: AuditCheckpointTrust,
  untrustedCode: ControlAggregateErrorCode,
): Promise<void> {
  assertCheckpointTrustConfigured(trust);
  const trusted = trust.find((candidate) =>
    candidate.keyId === checkpoint.keyId && sameBytes(candidate.publicKey, checkpoint.publicKey));
  if (trusted === undefined) {
    controlError(untrustedCode, "the audit checkpoint signer key is not trusted");
  }
  const message = await auditCheckpointSigningMessage(
    tenantId,
    checkpoint.throughSequence,
    checkpoint.throughHash,
    checkpoint.keyId,
  );
  let verified = false;
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      Uint8Array.from(trusted.publicKey),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    verified = await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      Uint8Array.from(checkpoint.signature),
      message,
    );
  } catch {
    verified = false;
  }
  if (!verified) {
    controlError("INVALID_ARGUMENT", "audit checkpoint signature does not verify");
  }
}

export type AuditMaintenanceRecord =
  | {
      readonly kind: "checkpoint";
      readonly checkpoint: AuditCheckpointAttestation;
    }
  | {
      readonly kind: "prune";
      readonly checkpointSequence: number;
      readonly throughSequence: number;
      readonly throughHash: Digest;
    };

/**
 * Parses the record of a checkpoint or prune entry, or returns null for an
 * ordinary event. Malformed retention entries fail with errorCode.
 */
export function auditMaintenanceRecord(
  entry: AuditEntry,
  errorCode: ControlAggregateErrorCode = "FAILED_PRECONDITION",
): AuditMaintenanceRecord | null {
  const { event } = entry;
  if (
    event.eventType !== AUDIT_CHECKPOINT_EVENT_TYPE &&
    event.eventType !== AUDIT_PRUNE_EVENT_TYPE
  ) {
    return null;
  }
  const field = `audit entry ${entry.sequence}.event`;
  if (
    event.result !== "success" ||
    Object.values(event.correlation).some((value) => value !== null)
  ) {
    controlError(errorCode, `${field} is not a well-formed retention entry`);
  }
  if (event.eventType === AUDIT_CHECKPOINT_EVENT_TYPE) {
    const checkpoint = validatedCheckpointAttestation(
      event.metadata,
      `${field}.metadata`,
      errorCode,
    );
    if (checkpoint.throughSequence >= entry.sequence) {
      controlError(errorCode, `${field} checkpoints a later chain point`);
    }
    return { kind: "checkpoint", checkpoint };
  }
  const record = validatedExactFields(
    event.metadata,
    ["checkpointSequence", "throughSequence", "throughHash"],
    [],
    `${field}.metadata`,
    errorCode,
  );
  const checkpointSequence = validatedInteger(
    record.checkpointSequence,
    `${field}.metadata.checkpointSequence`,
    2,
  );
  const throughSequence = validatedInteger(
    record.throughSequence,
    `${field}.metadata.throughSequence`,
    1,
  );
  if (throughSequence >= checkpointSequence || checkpointSequence >= entry.sequence) {
    controlError(errorCode, `${field} prune references are out of order`);
  }
  return {
    kind: "prune",
    checkpointSequence,
    throughSequence,
    throughHash: validatedDigest(record.throughHash, `${field}.metadata.throughHash`),
  };
}

export interface AuditAppendHead {
  readonly tenantId: string;
  readonly sequence: number;
  readonly headHash: Digest;
  readonly previousTimestamp: number | null;
  readonly retentionThroughSequence: number;
}

export type PreparedAuditMaintenance =
  | {
      readonly kind: "checkpoint";
      readonly checkpoint: AuditCheckpointAttestation;
    }
  | {
      readonly kind: "prune";
      readonly checkpointSequence: number;
      readonly throughSequence: number;
      readonly throughHash: Digest;
    };

export interface PreparedAuditCommand {
  readonly commandId: string;
  readonly expectedSequence: number;
  /** The event the command appends: the caller's, or the cell's own retention record. */
  readonly event: AuditEventInput;
  readonly commandDigest: Digest;
  readonly maintenance: PreparedAuditMaintenance | null;
}

/**
 * Retained entries a checkpoint or prune is checked against. Each is
 * undefined when that sequence is pruned or beyond the head.
 */
export interface AuditMaintenanceView {
  readonly through: AuditEntry | undefined;
  readonly checkpoint: AuditEntry | undefined;
}

export type AppliedAuditCommand =
  | {
      readonly replayed: true;
      readonly outcome: AuditCommandOutcome;
      readonly commandDigest: Digest;
    }
  | {
      readonly replayed: false;
      readonly entry: AuditEntry;
      readonly receipt: ControlCommandReceipt<AuditCommandOutcome>;
      readonly outcome: AuditCommandOutcome;
      readonly commandDigest: Digest;
      /** The retention base after a prune; null for every other command. */
      readonly retention: AuditRetentionBase | null;
    };

export async function validateAuditEntryReceipt(
  tenantId: string,
  expectedSequence: number,
  expectedPreviousHash: Digest,
  previousTimestamp: number | null,
  entry: AuditEntry,
  receipt: ControlCommandReceipt<AuditCommandOutcome>,
): Promise<void> {
  validatedExactFields(
    entry,
    ["sequence", "previousHash", "hash", "event"],
    [],
    `audit entry ${expectedSequence}`,
    "FAILED_PRECONDITION",
  );
  if (entry.sequence !== expectedSequence) {
    controlError("FAILED_PRECONDITION", "audit entry sequence is not contiguous");
  }
  validatedDigest(entry.previousHash, `audit entry ${expectedSequence}.previousHash`);
  validatedDigest(entry.hash, `audit entry ${expectedSequence}.hash`);
  if (entry.previousHash !== expectedPreviousHash) {
    controlError("FAILED_PRECONDITION", "audit previousHash chain is broken");
  }
  const event = validatedAuditEvent(
    entry.event,
    `audit entry ${expectedSequence}.event`,
    null,
  );
  if (previousTimestamp !== null && event.timestamp < previousTimestamp) {
    controlError("FAILED_PRECONDITION", "audit timestamps must not decrease");
  }

  validatedExactFields(
    receipt,
    ["commandId", "commandDigest", "committedSequence", "outcome"],
    [],
    `audit receipt ${expectedSequence}`,
    "FAILED_PRECONDITION",
  );
  const commandId = validatedIdentifier(
    receipt.commandId,
    `audit receipt ${expectedSequence}.commandId`,
  );
  const commandDigest = validatedDigest(
    receipt.commandDigest,
    `audit receipt ${expectedSequence}.commandDigest`,
  );
  if (receipt.committedSequence !== expectedSequence) {
    controlError("FAILED_PRECONDITION", "audit receipt sequence is not contiguous");
  }
  const outcome = validatedExactFields(
    receipt.outcome,
    ["kind", "sequence", "hash"],
    [],
    `audit receipt ${expectedSequence}.outcome`,
    "FAILED_PRECONDITION",
  );
  if (
    outcome.kind !== "audit_event_appended" ||
    outcome.sequence !== expectedSequence ||
    outcome.hash !== entry.hash
  ) {
    controlError("FAILED_PRECONDITION", "audit receipt disagrees with its entry");
  }
  validatedDigest(outcome.hash, `audit receipt ${expectedSequence}.outcome.hash`);

  const expectedHash = await auditEntryHash(
    tenantId,
    expectedSequence,
    expectedPreviousHash,
    commandId,
    commandDigest,
    event,
  );
  if (entry.hash !== expectedHash) {
    controlError(
      "FAILED_PRECONDITION",
      `audit entry ${expectedSequence} hash is invalid`,
    );
  }
}

export function validatedAuditRetention(
  value: unknown,
  field: string,
): AuditRetentionBase {
  const record = validatedExactFields(
    value,
    ["throughSequence", "throughHash"],
    [],
    field,
    "FAILED_PRECONDITION",
  );
  const throughSequence = validatedInteger(
    record.throughSequence,
    `${field}.throughSequence`,
    0,
  );
  const throughHash = validatedDigest(record.throughHash, `${field}.throughHash`);
  if ((throughSequence === 0) !== (throughHash === AUDIT_GENESIS_HASH)) {
    controlError("FAILED_PRECONDITION", `${field} genesis point is inconsistent`);
  }
  return { throughSequence, throughHash };
}

function assertAuditStateShape(state: AuditAggregateState): void {
  validatedExactFields(
    state,
    AUDIT_STATE_FIELDS,
    [],
    "state",
    "FAILED_PRECONDITION",
  );
  if (state.schemaVersion !== CONTROL_STATE_SCHEMA_VERSION) {
    controlError("FAILED_PRECONDITION", "state schemaVersion is unsupported");
  }
  validatedIdentifier(state.tenantId, "state.tenantId");
  validatedInteger(state.sequence, "state.sequence", 0);
  validatedDigest(state.headHash, "state.headHash");
  const retention = validatedAuditRetention(state.retention, "state.retention");
  const base = retention.throughSequence;
  if (base > state.sequence) {
    controlError("FAILED_PRECONDITION", "audit retention base is beyond the head");
  }
  if (!Array.isArray(state.entries) || !Array.isArray(state.commandReceipts)) {
    controlError("FAILED_PRECONDITION", "audit entries and receipts must be arrays");
  }
  if (
    state.entries.length !== state.sequence - base ||
    state.commandReceipts.length !== state.sequence - base
  ) {
    controlError("FAILED_PRECONDITION", "audit sequence, entries, and receipts must agree");
  }
  let expectedPreviousHash = retention.throughHash;
  let previousTimestamp = -1;
  let latestPrune: Extract<AuditMaintenanceRecord, { kind: "prune" }> | null = null;
  for (const [index, entry] of state.entries.entries()) {
    validatedExactFields(
      entry,
      ["sequence", "previousHash", "hash", "event"],
      [],
      `state.entries[${index}]`,
      "FAILED_PRECONDITION",
    );
    if (entry.sequence !== base + index + 1) {
      controlError("FAILED_PRECONDITION", "audit entry sequence is not contiguous");
    }
    validatedDigest(entry.previousHash, `state.entries[${index}].previousHash`);
    validatedDigest(entry.hash, `state.entries[${index}].hash`);
    if (entry.previousHash !== expectedPreviousHash) {
      controlError("FAILED_PRECONDITION", "audit previousHash chain is broken");
    }
    const validatedEvent = validatedAuditEvent(
      entry.event,
      `state.entries[${index}].event`,
      null,
    );
    if (validatedEvent.timestamp < previousTimestamp) {
      controlError("FAILED_PRECONDITION", "audit timestamps must not decrease");
    }
    const maintenance = auditMaintenanceRecord(entry);
    if (maintenance?.kind === "prune") {
      latestPrune = maintenance;
    } else if (
      maintenance?.kind === "checkpoint" &&
      maintenance.checkpoint.throughSequence > base &&
      state.entries[maintenance.checkpoint.throughSequence - base - 1]?.hash !==
        maintenance.checkpoint.throughHash
    ) {
      controlError("FAILED_PRECONDITION", "audit checkpoint disagrees with the chain");
    }
    previousTimestamp = validatedEvent.timestamp;
    expectedPreviousHash = entry.hash;
  }
  if (
    (base === 0 && latestPrune !== null) ||
    (base > 0 &&
      (latestPrune === null ||
        latestPrune.throughSequence !== base ||
        latestPrune.throughHash !== retention.throughHash))
  ) {
    controlError("FAILED_PRECONDITION", "audit retention base disagrees with its prune entry");
  }
  const expectedHead = state.entries.at(-1)?.hash ?? retention.throughHash;
  if (state.headHash !== expectedHead) {
    controlError("FAILED_PRECONDITION", "audit headHash does not match the chain head");
  }
  const commandIds = new Set<string>();
  for (const [index, receipt] of state.commandReceipts.entries()) {
    validatedExactFields(
      receipt,
      ["commandId", "commandDigest", "committedSequence", "outcome"],
      [],
      `state.commandReceipts[${index}]`,
      "FAILED_PRECONDITION",
    );
    const commandId = validatedIdentifier(receipt.commandId, `receipt[${index}].commandId`);
    if (commandIds.has(commandId)) {
      controlError("FAILED_PRECONDITION", "audit receipt IDs must be unique");
    }
    commandIds.add(commandId);
    validatedDigest(receipt.commandDigest, `receipt[${index}].commandDigest`);
    if (receipt.committedSequence !== base + index + 1) {
      controlError("FAILED_PRECONDITION", "audit receipt sequence is not contiguous");
    }
    const outcomeField = `receipt[${index}].outcome`;
    const outcome = validatedExactFields(
      receipt.outcome,
      ["kind", "sequence", "hash"],
      [],
      outcomeField,
    );
    if (outcome.kind !== "audit_event_appended") {
      controlError("FAILED_PRECONDITION", `${outcomeField}.kind is invalid`);
    }
    validatedInteger(outcome.sequence, `${outcomeField}.sequence`, 1);
    validatedDigest(outcome.hash, `${outcomeField}.hash`);
    const entry = state.entries[index];
    if (
      entry === undefined ||
      receipt.outcome.sequence !== entry.sequence ||
      receipt.outcome.hash !== entry.hash
    ) {
      controlError("FAILED_PRECONDITION", "audit receipt disagrees with its entry");
    }
  }
  assertEncodedSize(state, "state", AUDIT_STATE_MAX_BYTES, "FAILED_PRECONDITION");
}

export function createAuditState(input: CreateAuditStateInput): AuditAggregateState {
  validatedExactFields(input, ["tenantId"], [], "input");
  const state: AuditAggregateState = {
    schemaVersion: CONTROL_STATE_SCHEMA_VERSION,
    tenantId: validatedIdentifier(input.tenantId, "input.tenantId"),
    sequence: 0,
    headHash: AUDIT_GENESIS_HASH,
    retention: { ...AUDIT_GENESIS_RETENTION },
    entries: [],
    commandReceipts: [],
  };
  assertAuditStateShape(state);
  return state;
}

export async function validateAuditState(state: AuditAggregateState): Promise<void> {
  assertAuditStateShape(state);
  const base = state.retention.throughSequence;
  let expectedPreviousHash = state.retention.throughHash;
  let previousTimestamp: number | null = null;
  for (const [index, entry] of state.entries.entries()) {
    const receipt = state.commandReceipts[index];
    if (receipt === undefined) {
      controlError(
        "FAILED_PRECONDITION",
        `audit entry ${entry.sequence} has no authoritative command receipt`,
      );
    }
    await validateAuditEntryReceipt(
      state.tenantId,
      base + index + 1,
      expectedPreviousHash,
      previousTimestamp,
      entry,
      receipt,
    );
    expectedPreviousHash = entry.hash;
    previousTimestamp = entry.event.timestamp;
  }
  if (state.headHash !== expectedPreviousHash) {
    controlError("FAILED_PRECONDITION", "audit head hash is invalid");
  }
}

export function validateAuditReadRequest(
  tenantId: string,
  afterSequenceInput: number,
  limitInput: number,
  authority: ControlAuthoritySnapshot,
  now: number,
): { readonly afterSequence: number; readonly limit: number } {
  validatedAuthority(
    authority,
    { tenantId, subjectKind: "tenant", subjectId: tenantId },
    now,
    "audit.read",
  );
  const afterSequence = validatedInteger(afterSequenceInput, "afterSequence", 0);
  const limit = validatedInteger(limitInput, "limit", 1);
  if (limit > 1_000) {
    controlError("INVALID_ARGUMENT", "audit read limit cannot exceed 1000");
  }
  return { afterSequence, limit };
}

export function validateAuditStatusRequest(
  tenantId: string,
  authority: ControlAuthoritySnapshot,
  now: number,
): void {
  validatedAuthority(
    authority,
    { tenantId, subjectKind: "tenant", subjectId: tenantId },
    now,
    "audit.read",
  );
}

export async function readAuditEntries(
  state: AuditAggregateState,
  afterSequenceInput: number,
  limitInput: number,
  authority: ControlAuthoritySnapshot,
  now: number,
): Promise<AuditReadResult> {
  await validateAuditState(state);
  const { afterSequence, limit } = validateAuditReadRequest(
    state.tenantId,
    afterSequenceInput,
    limitInput,
    authority,
    now,
  );
  const retention = structuredClone(state.retention);
  if (afterSequence < retention.throughSequence) {
    return { kind: "pruned", retention };
  }
  return {
    kind: "entries",
    retention,
    entries: structuredClone(
      state.entries.filter((entry) => entry.sequence > afterSequence).slice(0, limit),
    ),
  };
}

function maintenanceEvent(
  now: number,
  actorUserId: string,
  eventType: string,
  metadata: unknown,
): AuditEventInput {
  return validatedAuditEvent(
    {
      timestamp: now,
      actorUserId,
      eventType,
      result: "success",
      correlation: { ...NULL_CORRELATION },
      metadata,
    },
    "retention event",
    now,
  );
}

/**
 * Validates a command and computes its digest. Checkpoint trust is not
 * consulted here: it applies only to a new entry (applyPreparedAuditCommand).
 */
export async function prepareAuditCommand(
  tenantId: string,
  command: AuditCommand,
): Promise<PreparedAuditCommand> {
  const commandRecord = validatedDataRecord(command, "command");
  const kind = commandRecord.kind;
  if (
    kind !== "append_audit_event" &&
    kind !== "record_audit_checkpoint" &&
    kind !== "prune_audit_prefix"
  ) {
    controlError("INVALID_ARGUMENT", "unknown Audit command kind");
  }
  const payloadFields = kind === "append_audit_event"
    ? ["event"]
    : kind === "record_audit_checkpoint"
      ? ["checkpoint"]
      : ["checkpointSequence", "throughSequence", "throughHash"];
  validatedExactFields(
    command,
    ["kind", "commandId", "expectedSequence", "now", "authority", ...payloadFields],
    [],
    "command",
  );
  const commandId = validatedIdentifier(commandRecord.commandId, "command.commandId");
  const expectedSequence = validatedInteger(
    commandRecord.expectedSequence,
    "command.expectedSequence",
    0,
  );
  const now = validatedInteger(commandRecord.now, "command.now", 0);
  const authority = validatedAuthority(
    commandRecord.authority,
    { tenantId, subjectKind: "tenant", subjectId: tenantId },
    now,
    kind === "append_audit_event"
      ? "audit.append"
      : kind === "record_audit_checkpoint"
        ? "audit.checkpoint"
        : "audit.prune",
  );

  if (kind === "append_audit_event") {
    const event = validatedAuditEvent(commandRecord.event, "command.event", now);
    if (event.actorUserId !== authority.actorUserId) {
      controlError("PERMISSION_DENIED", "audit actor must match the authenticated actor");
    }
    if (event.eventType.startsWith(AUDIT_RESERVED_EVENT_TYPE_PREFIX)) {
      controlError(
        "INVALID_ARGUMENT",
        `audit event types starting with ${AUDIT_RESERVED_EVENT_TYPE_PREFIX} are reserved`,
      );
    }
    const commandDigest = await semanticCommandDigest(
      "circulusd.state-app.audit-command",
      { tenantId, kind, commandId, expectedSequence, event },
    );
    return { commandId, expectedSequence, event, commandDigest, maintenance: null };
  }

  if (kind === "record_audit_checkpoint") {
    const checkpoint = validatedCheckpointAttestation(
      commandRecord.checkpoint,
      "command.checkpoint",
      "INVALID_ARGUMENT",
    );
    if (checkpoint.throughSequence > expectedSequence) {
      controlError("INVALID_ARGUMENT", "an audit checkpoint cannot cover a later sequence");
    }
    const commandDigest = await semanticCommandDigest(
      "circulusd.state-app.audit-command",
      { tenantId, kind, commandId, expectedSequence, checkpoint },
    );
    return {
      commandId,
      expectedSequence,
      event: maintenanceEvent(
        now,
        authority.actorUserId,
        AUDIT_CHECKPOINT_EVENT_TYPE,
        checkpoint,
      ),
      commandDigest,
      maintenance: { kind: "checkpoint", checkpoint },
    };
  }

  const checkpointSequence = validatedInteger(
    commandRecord.checkpointSequence,
    "command.checkpointSequence",
    2,
  );
  const throughSequence = validatedInteger(
    commandRecord.throughSequence,
    "command.throughSequence",
    1,
  );
  const throughHash = validatedDigest(commandRecord.throughHash, "command.throughHash");
  if (throughSequence >= checkpointSequence || checkpointSequence > expectedSequence) {
    controlError(
      "INVALID_ARGUMENT",
      "an audit prune must end before a checkpoint entry at or below the head",
    );
  }
  const commandDigest = await semanticCommandDigest(
    "circulusd.state-app.audit-command",
    {
      tenantId,
      kind,
      commandId,
      expectedSequence,
      checkpointSequence,
      throughSequence,
      throughHash,
    },
  );
  return {
    commandId,
    expectedSequence,
    event: maintenanceEvent(now, authority.actorUserId, AUDIT_PRUNE_EVENT_TYPE, {
      checkpointSequence,
      throughSequence,
      throughHash,
    }),
    commandDigest,
    maintenance: { kind: "prune", checkpointSequence, throughSequence, throughHash },
  };
}

/** The retained sequences a checkpoint or prune must be checked against. */
export function auditMaintenanceTargets(
  maintenance: PreparedAuditMaintenance,
): { readonly through: number; readonly checkpoint: number | null } {
  return maintenance.kind === "checkpoint"
    ? { through: maintenance.checkpoint.throughSequence, checkpoint: null }
    : { through: maintenance.throughSequence, checkpoint: maintenance.checkpointSequence };
}

async function assertMaintenanceAllowed(
  maintenance: PreparedAuditMaintenance,
  head: AuditAppendHead,
  view: AuditMaintenanceView | null,
  trust: AuditCheckpointTrust,
): Promise<AuditRetentionBase | null> {
  const base = head.retentionThroughSequence;
  if (maintenance.kind === "checkpoint") {
    await verifyTrustedCheckpoint(
      head.tenantId,
      maintenance.checkpoint,
      trust,
      "PERMISSION_DENIED",
    );
    const { throughSequence, throughHash } = maintenance.checkpoint;
    if (throughSequence <= base) {
      controlError("FAILED_PRECONDITION", "an audit checkpoint cannot cover a pruned point");
    }
    if (view?.through?.sequence !== throughSequence || view.through.hash !== throughHash) {
      controlError("FAILED_PRECONDITION", "audit checkpoint hash does not match the chain");
    }
    return null;
  }
  assertCheckpointTrustConfigured(trust);
  const { checkpointSequence, throughSequence, throughHash } = maintenance;
  if (throughSequence <= base) {
    controlError("FAILED_PRECONDITION", "the audit prefix is already pruned");
  }
  if (throughSequence - base > AUDIT_PRUNE_MAX_ENTRIES) {
    controlError(
      "FAILED_PRECONDITION",
      `an audit prune may remove at most ${AUDIT_PRUNE_MAX_ENTRIES} entries`,
    );
  }
  const checkpointEntry = view?.checkpoint;
  const checkpoint = checkpointEntry?.sequence === checkpointSequence
    ? auditMaintenanceRecord(checkpointEntry)
    : null;
  if (checkpoint?.kind !== "checkpoint") {
    controlError(
      "FAILED_PRECONDITION",
      `audit entry ${checkpointSequence} is not a retained checkpoint`,
    );
  }
  if (checkpoint.checkpoint.throughSequence < throughSequence) {
    controlError("FAILED_PRECONDITION", "the audit prefix is not covered by the checkpoint");
  }
  // A checkpoint authorizes a prune only while its signer key is still pinned.
  await verifyTrustedCheckpoint(
    head.tenantId,
    checkpoint.checkpoint,
    trust,
    "FAILED_PRECONDITION",
  );
  if (view?.through?.sequence !== throughSequence || view.through.hash !== throughHash) {
    controlError("FAILED_PRECONDITION", "audit prune hash does not match the chain");
  }
  return { throughSequence, throughHash };
}

export async function applyPreparedAuditCommand(
  head: AuditAppendHead,
  command: PreparedAuditCommand,
  existingReceipt: ControlCommandReceipt<AuditCommandOutcome> | undefined,
  view: AuditMaintenanceView | null,
  trust: AuditCheckpointTrust,
): Promise<AppliedAuditCommand> {
  if (existingReceipt !== undefined) {
    if (
      existingReceipt.commandId !== command.commandId ||
      existingReceipt.commandDigest !== command.commandDigest
    ) {
      controlError(
        "IDEMPOTENCY_CONFLICT",
        `commandId ${command.commandId} was reused with a different semantic digest`,
      );
    }
    return {
      outcome: structuredClone(existingReceipt.outcome),
      commandDigest: command.commandDigest,
      replayed: true,
    };
  }
  if (command.expectedSequence < head.retentionThroughSequence) {
    // Had this command committed, its receipt would now be pruned: whether it
    // did can no longer be answered, so it is neither replayed nor appended.
    controlError(
      "FAILED_PRECONDITION",
      `audit receipts through sequence ${head.retentionThroughSequence} are outside the retention window`,
    );
  }
  if (command.expectedSequence !== head.sequence) {
    controlError(
      "CONFLICT",
      `expected sequence ${command.expectedSequence}, current is ${head.sequence}`,
    );
  }
  if (
    head.previousTimestamp !== null &&
    command.event.timestamp < head.previousTimestamp
  ) {
    controlError("FAILED_PRECONDITION", "audit event timestamp cannot move backwards");
  }
  const retention = command.maintenance === null
    ? null
    : await assertMaintenanceAllowed(command.maintenance, head, view, trust);

  const sequence = head.sequence + 1;
  const hash = await auditEntryHash(
    head.tenantId,
    sequence,
    head.headHash,
    command.commandId,
    command.commandDigest,
    command.event,
  );
  const entry: AuditEntry = {
    sequence,
    previousHash: head.headHash,
    hash,
    event: command.event,
  };
  const outcome: AuditCommandOutcome = {
    kind: "audit_event_appended",
    sequence,
    hash,
  };
  return {
    entry,
    receipt: {
      commandId: command.commandId,
      commandDigest: command.commandDigest,
      committedSequence: sequence,
      outcome,
    },
    outcome,
    commandDigest: command.commandDigest,
    replayed: false,
    retention,
  };
}

/**
 * The bound a command's resulting retained segment must fit: ordinary appends
 * leave the maintenance reserve free for checkpoint and prune entries.
 */
export function auditStateLimitBytes(command: PreparedAuditCommand): number {
  return command.maintenance === null ? AUDIT_APPEND_MAX_STATE_BYTES : AUDIT_STATE_MAX_BYTES;
}

/**
 * trust is the pinned checkpoint signer keys; with none, checkpoint and prune
 * commands are refused and ordinary appends are unaffected.
 */
export async function applyAuditCommand(
  state: AuditAggregateState,
  command: AuditCommand,
  trust: AuditCheckpointTrust = [],
): Promise<ApplyAuditCommandResult> {
  await validateAuditState(state);
  const prepared = await prepareAuditCommand(state.tenantId, command);
  const receipt = state.commandReceipts.find(
    (candidate) => candidate.commandId === prepared.commandId,
  );
  const base = state.retention.throughSequence;
  const retainedEntry = (sequence: number | null): AuditEntry | undefined =>
    sequence !== null && sequence > base && sequence <= state.sequence
      ? state.entries[sequence - base - 1]
      : undefined;
  const targets = prepared.maintenance === null
    ? null
    : auditMaintenanceTargets(prepared.maintenance);
  const applied = await applyPreparedAuditCommand(
    {
      tenantId: state.tenantId,
      sequence: state.sequence,
      headHash: state.headHash,
      previousTimestamp: state.entries.at(-1)?.event.timestamp ?? null,
      retentionThroughSequence: base,
    },
    prepared,
    receipt,
    targets === null
      ? null
      : {
          through: retainedEntry(targets.through),
          checkpoint: retainedEntry(targets.checkpoint),
        },
    trust,
  );
  if (applied.replayed) {
    return {
      state,
      outcome: applied.outcome,
      commandDigest: applied.commandDigest,
      replayed: true,
    };
  }
  const next = structuredClone(state);
  next.sequence = applied.entry.sequence;
  next.headHash = applied.entry.hash;
  next.entries.push(applied.entry);
  next.commandReceipts.push(applied.receipt);
  if (applied.retention !== null) {
    const through = applied.retention.throughSequence;
    next.retention = structuredClone(applied.retention);
    next.entries = next.entries.filter((entry) => entry.sequence > through);
    next.commandReceipts = next.commandReceipts.filter(
      (candidate) => candidate.committedSequence > through,
    );
  }
  assertEncodedSize(
    next,
    "next state",
    auditStateLimitBytes(prepared),
    "RESOURCE_EXHAUSTED",
  );
  await validateAuditState(next);
  return {
    state: next,
    outcome: structuredClone(applied.outcome),
    commandDigest: applied.commandDigest,
    replayed: false,
  };
}
