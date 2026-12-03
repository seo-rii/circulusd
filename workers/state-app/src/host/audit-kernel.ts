import {
  digestStructuredValue,
  encodeCanonicalCbor,
  isDigest,
  type Digest,
} from "@circulusd/protocol-types";

import {
  AUDIT_GENESIS_HASH,
  CONTROL_STATE_SCHEMA_VERSION,
  applyPreparedAuditCommand,
  auditMaintenanceRecord,
  auditMaintenanceTargets,
  auditStateLimitBytes,
  controlError,
  createAuditState,
  prepareAuditCommand,
  validateAuditEntryReceipt,
  validateAuditReadRequest,
  validateAuditState,
  validateAuditStatusRequest,
  type AuditCapacityPressure,
  type AuditCheckpointSummary,
  type AuditCheckpointTrust,
  type AuditCommand,
  type AuditCommandOutcome,
  type AuditEntry,
  type AuditReadResult,
  type AuditRetentionBase,
  type AuditStatus,
  type ControlCommandReceipt,
  type CreateAuditStateInput,
} from "../control/index.ts";
import {
  AUDIT_APPEND_MAX_STATE_BYTES,
  AUDIT_STATE_MAX_BYTES,
} from "../control/validation.ts";
import { auditCellName } from "./names.ts";
import {
  HostContractError,
  type CellRoutePort,
  type CommittedCommandResult,
  type DurableObjectStatePort,
  type InitializationResult,
  type TransactionalStoragePort,
  type TransactionPort,
} from "./contracts.ts";

const AUDIT_STORAGE_FORMAT_VERSION = 1 as const;
const AUDIT_ANCHOR_KEY = "circulusd.state-app.audit.v1.anchor";
const AUDIT_HEAD_KEY = "circulusd.state-app.audit.v1.head";
const AUDIT_RETENTION_KEY = "circulusd.state-app.audit.v1.retention";
const AUDIT_ENTRY_KEY_PREFIX = "circulusd.state-app.audit.v1.entry";
const AUDIT_COMMAND_KEY_PREFIX = "circulusd.state-app.audit.v1.command";
const AUDIT_COMMAND_COPY_KEY_PREFIX = "circulusd.state-app.audit.v1.command-copy";
const MAX_CELL_NAME_BYTES = 2_048;
const MAX_PHYSICAL_ID_BYTES = 256;
const MAX_AGGREGATE_RECORD_ITEMS = 100_000;
const AGGREGATE_RECORD_WRAPPER_ITEMS = 12;
/** Items above the ordinary append limit kept for checkpoint and prune entries. */
const AUDIT_MAINTENANCE_RESERVE_ITEMS = 1_024;
const AUDIT_MAXIMUM_STATE_ITEMS =
  MAX_AGGREGATE_RECORD_ITEMS - AGGREGATE_RECORD_WRAPPER_ITEMS;
const AUDIT_APPEND_MAX_STATE_ITEMS =
  AUDIT_MAXIMUM_STATE_ITEMS - AUDIT_MAINTENANCE_RESERVE_ITEMS;
const AUDIT_PRESSURE_WARNING_RATIO = 0.8;
const AUDIT_PRESSURE_CRITICAL_RATIO = 0.95;
/**
 * Item count of an empty state in the stored per-entry lifetime accounting,
 * which predates retention and so has no retention field.
 */
const EMPTY_AUDIT_LIFETIME_STATE_ITEMS = 13;
const textEncoder = new TextEncoder();

interface StoredAuditAnchor {
  readonly formatVersion: typeof AUDIT_STORAGE_FORMAT_VERSION;
  readonly aggregateKind: "audit";
  readonly initializationDigest: Digest;
  readonly cellName: string;
  readonly physicalCellId: string;
  readonly schemaVersion: typeof CONTROL_STATE_SCHEMA_VERSION;
  readonly tenantId: string;
}

/**
 * The byte and item sums are cumulative over the whole chain (sequence 1
 * through the head), including pruned entries; the retained segment's size is
 * their difference from the retention record's sums.
 */
interface StoredAuditHead {
  readonly formatVersion: typeof AUDIT_STORAGE_FORMAT_VERSION;
  readonly aggregateKind: "audit";
  readonly initializationDigest: Digest;
  readonly cellName: string;
  readonly physicalCellId: string;
  readonly schemaVersion: typeof CONTROL_STATE_SCHEMA_VERSION;
  readonly tenantId: string;
  readonly sequence: number;
  readonly headHash: Digest;
  readonly lastTimestamp: number | null;
  readonly entriesEncodedBytes: number;
  readonly receiptsEncodedBytes: number;
  readonly stateEncodedBytes: number;
  readonly entriesItems: number;
  readonly receiptsItems: number;
  readonly stateItems: number;
}

interface StoredAuditEntry {
  readonly formatVersion: typeof AUDIT_STORAGE_FORMAT_VERSION;
  readonly entry: AuditEntry;
  readonly receipt: ControlCommandReceipt<AuditCommandOutcome>;
  readonly entriesEncodedBytes: number;
  readonly receiptsEncodedBytes: number;
  readonly stateEncodedBytes: number;
  readonly entriesItems: number;
  readonly receiptsItems: number;
  readonly stateItems: number;
}

interface StoredAuditCommandIndex {
  readonly formatVersion: typeof AUDIT_STORAGE_FORMAT_VERSION;
  readonly commandId: string;
  readonly committedSequence: number;
}

/**
 * Written by the first checkpoint or prune; absent means nothing was pruned
 * and no checkpoint was recorded. The sums are the cumulative sums at
 * throughSequence. pruneSequence names the latest prune entry, which carries
 * the same through point in the chain itself.
 */
interface StoredAuditRetention {
  readonly formatVersion: typeof AUDIT_STORAGE_FORMAT_VERSION;
  readonly throughSequence: number;
  readonly throughHash: Digest;
  readonly entriesEncodedBytes: number;
  readonly receiptsEncodedBytes: number;
  readonly entriesItems: number;
  readonly receiptsItems: number;
  readonly pruneSequence: number | null;
  readonly latestCheckpoint: AuditCheckpointSummary | null;
}

const GENESIS_STORED_RETENTION: StoredAuditRetention = Object.freeze({
  formatVersion: AUDIT_STORAGE_FORMAT_VERSION,
  throughSequence: 0,
  throughHash: AUDIT_GENESIS_HASH,
  entriesEncodedBytes: 0,
  receiptsEncodedBytes: 0,
  entriesItems: 0,
  receiptsItems: 0,
  pruneSequence: null,
  latestCheckpoint: null,
});

/** The chain point an entry is validated against: its predecessor. */
interface AuditChainPoint {
  readonly sequence: number;
  readonly hash: Digest;
  readonly entriesEncodedBytes: number;
  readonly receiptsEncodedBytes: number;
  readonly entriesItems: number;
  readonly receiptsItems: number;
}

interface AuditRetainedUsage {
  readonly retainedEntries: number;
  readonly encodedBytes: number;
  readonly items: number;
}

function entryPoint(stored: StoredAuditEntry): AuditChainPoint {
  return {
    sequence: stored.entry.sequence,
    hash: stored.entry.hash,
    entriesEncodedBytes: stored.entriesEncodedBytes,
    receiptsEncodedBytes: stored.receiptsEncodedBytes,
    entriesItems: stored.entriesItems,
    receiptsItems: stored.receiptsItems,
  };
}

function headPoint(head: StoredAuditHead): AuditChainPoint {
  return {
    sequence: head.sequence,
    hash: head.headHash,
    entriesEncodedBytes: head.entriesEncodedBytes,
    receiptsEncodedBytes: head.receiptsEncodedBytes,
    entriesItems: head.entriesItems,
    receiptsItems: head.receiptsItems,
  };
}

/** The retention base as a predecessor: the first retained entry links to it. */
function retentionPoint(retention: StoredAuditRetention): AuditChainPoint {
  return {
    sequence: retention.throughSequence,
    hash: retention.throughHash,
    entriesEncodedBytes: retention.entriesEncodedBytes,
    receiptsEncodedBytes: retention.receiptsEncodedBytes,
    entriesItems: retention.entriesItems,
    receiptsItems: retention.receiptsItems,
  };
}

function retentionBase(retention: StoredAuditRetention): AuditRetentionBase {
  return {
    throughSequence: retention.throughSequence,
    throughHash: retention.throughHash,
  };
}

function cloneBoundary<Value>(value: Value, label: string): Value {
  try {
    return structuredClone(value);
  } catch (error) {
    throw new HostContractError(
      "STRUCTURED_CLONE_FAILED",
      `${label} is not structured-cloneable`,
      { cause: error },
    );
  }
}

function cloneStoredValue(value: unknown, label: string): unknown {
  try {
    return structuredClone(value);
  } catch (error) {
    throw new HostContractError("CORRUPT_STATE", `${label} cannot be cloned`, {
      cause: error,
    });
  }
}

function exactStoredRecord(
  value: unknown,
  expectedFields: readonly string[],
  label: string,
): Record<string, unknown> {
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    (Object.getPrototypeOf(value) !== Object.prototype &&
      Object.getPrototypeOf(value) !== null)
  ) {
    throw new HostContractError("CORRUPT_STATE", `${label} is not a plain object`);
  }
  const keys = Reflect.ownKeys(value);
  if (
    keys.some((key) => typeof key !== "string") ||
    keys.length !== expectedFields.length ||
    expectedFields.some((field) => !Object.prototype.hasOwnProperty.call(value, field))
  ) {
    throw new HostContractError("CORRUPT_STATE", `${label} shape is invalid`);
  }
  return value as Record<string, unknown>;
}

function transactionalStorage(state: DurableObjectStatePort): TransactionalStoragePort {
  if (typeof state !== "object" || state === null) {
    throw new HostContractError(
      "STORAGE_CONTRACT",
      "Durable Object state must provide transactional storage",
    );
  }
  const storage = (state as { readonly storage?: unknown }).storage;
  if (
    typeof storage !== "object" ||
    storage === null ||
    typeof (storage as { readonly transaction?: unknown }).transaction !== "function"
  ) {
    throw new HostContractError(
      "STORAGE_CONTRACT",
      "Durable Object storage must provide transaction(callback)",
    );
  }
  return storage as TransactionalStoragePort;
}

function checkedTransaction(transaction: TransactionPort): TransactionPort {
  if (
    typeof transaction !== "object" ||
    transaction === null ||
    typeof (transaction as { readonly get?: unknown }).get !== "function" ||
    typeof (transaction as { readonly put?: unknown }).put !== "function" ||
    typeof (transaction as { readonly delete?: unknown }).delete !== "function"
  ) {
    throw new HostContractError(
      "STORAGE_CONTRACT",
      "storage transaction must provide get(key), put(key, value), and delete(key)",
    );
  }
  return transaction;
}

function checkedNonNegativeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function encodedArrayHeaderBytes(length: number): number {
  if (length < 24) {
    return 1;
  }
  if (length <= 0xff) {
    return 2;
  }
  if (length <= 0xffff) {
    return 3;
  }
  if (length <= 0xffff_ffff) {
    return 5;
  }
  return 9;
}

/**
 * The stored per-entry and head size fields: a state holding every entry
 * since genesis, in the layout that predates retention. They only grow, and
 * are kept so the records written before retention still validate.
 */
function lifetimeStateEncodedBytes(
  tenantId: string,
  sequence: number,
  headHash: Digest,
  entriesEncodedBytes: number,
  receiptsEncodedBytes: number,
): number {
  const emptyStateBytes = encodeCanonicalCbor({
    schemaVersion: CONTROL_STATE_SCHEMA_VERSION,
    tenantId,
    sequence,
    headHash,
    entries: [],
    commandReceipts: [],
  }).byteLength;
  return emptyStateBytes - 2 +
    encodedArrayHeaderBytes(sequence) * 2 +
    entriesEncodedBytes +
    receiptsEncodedBytes;
}

/** The encoded size of the pure aggregate state holding the retained segment. */
function retainedStateEncodedBytes(
  tenantId: string,
  sequence: number,
  headHash: Digest,
  retention: AuditRetentionBase,
  retainedEntries: number,
  entriesEncodedBytes: number,
  receiptsEncodedBytes: number,
): number {
  const emptyStateBytes = encodeCanonicalCbor({
    schemaVersion: CONTROL_STATE_SCHEMA_VERSION,
    tenantId,
    sequence,
    headHash,
    retention,
    entries: [],
    commandReceipts: [],
  }).byteLength;
  return emptyStateBytes - 2 +
    encodedArrayHeaderBytes(retainedEntries) * 2 +
    entriesEncodedBytes +
    receiptsEncodedBytes;
}

function normalizedItemCount(value: unknown): number {
  let items = 0;
  const pending = [value];
  while (pending.length > 0) {
    const current = pending.pop();
    items += 1;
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
    const entries = Object.entries(current);
    items += entries.length;
    for (const [, entry] of entries) {
      pending.push(entry);
    }
  }
  return items;
}

const EMPTY_AUDIT_RETAINED_STATE_ITEMS = normalizedItemCount(
  createAuditState({ tenantId: "item-count" }),
);

function retainedUsage(
  tenantId: string,
  head: Pick<
    StoredAuditHead,
    | "sequence"
    | "headHash"
    | "entriesEncodedBytes"
    | "receiptsEncodedBytes"
    | "entriesItems"
    | "receiptsItems"
  >,
  retention: StoredAuditRetention,
): AuditRetainedUsage {
  const retainedEntries = head.sequence - retention.throughSequence;
  const entriesEncodedBytes = head.entriesEncodedBytes - retention.entriesEncodedBytes;
  const receiptsEncodedBytes = head.receiptsEncodedBytes - retention.receiptsEncodedBytes;
  const entriesItems = head.entriesItems - retention.entriesItems;
  const receiptsItems = head.receiptsItems - retention.receiptsItems;
  if (
    retainedEntries < 0 ||
    entriesEncodedBytes < 0 ||
    receiptsEncodedBytes < 0 ||
    entriesItems < 0 ||
    receiptsItems < 0
  ) {
    corruptState("stored audit retention sums exceed the head sums");
  }
  return {
    retainedEntries,
    encodedBytes: retainedStateEncodedBytes(
      tenantId,
      head.sequence,
      head.headHash,
      retentionBase(retention),
      retainedEntries,
      entriesEncodedBytes,
      receiptsEncodedBytes,
    ),
    items: EMPTY_AUDIT_RETAINED_STATE_ITEMS + entriesItems + receiptsItems,
  };
}

function capacityPressure(usage: AuditRetainedUsage): AuditCapacityPressure {
  const ratio = Math.max(
    usage.encodedBytes / AUDIT_APPEND_MAX_STATE_BYTES,
    usage.items / AUDIT_APPEND_MAX_STATE_ITEMS,
  );
  if (ratio >= AUDIT_PRESSURE_CRITICAL_RATIO) {
    return "critical";
  }
  return ratio >= AUDIT_PRESSURE_WARNING_RATIO ? "warning" : "normal";
}

function sequenceKey(sequence: number): string {
  return `${AUDIT_ENTRY_KEY_PREFIX}.${sequence.toString().padStart(16, "0")}`;
}

function encodedCommandKey(prefix: string, commandId: string): string {
  const encoded = textEncoder.encode(commandId);
  let suffix = "";
  for (const byte of encoded) {
    suffix += byte.toString(16).padStart(2, "0");
  }
  return `${prefix}.${suffix}`;
}

function commandKey(commandId: string): string {
  return encodedCommandKey(AUDIT_COMMAND_KEY_PREFIX, commandId);
}

function commandCopyKey(commandId: string): string {
  return encodedCommandKey(AUDIT_COMMAND_COPY_KEY_PREFIX, commandId);
}

function currentPhysicalCellId(route: CellRoutePort, cellName: string): string {
  if (
    cellName.length === 0 ||
    textEncoder.encode(cellName).byteLength > MAX_CELL_NAME_BYTES
  ) {
    throw new HostContractError("CELL_ID_MISMATCH", "logical cell name is invalid");
  }
  let physicalCellId: string;
  try {
    const expected = route.namespace.idFromName(cellName);
    if (!route.currentId.equals(expected)) {
      throw new Error("physical Durable Object ID differs from the routed ID");
    }
    physicalCellId = route.currentId.toString();
  } catch (error) {
    throw new HostContractError(
      "CELL_ID_MISMATCH",
      "logical aggregate is not hosted by its routed physical cell",
      { cause: error },
    );
  }
  if (
    physicalCellId.length === 0 ||
    textEncoder.encode(physicalCellId).byteLength > MAX_PHYSICAL_ID_BYTES
  ) {
    throw new HostContractError("CELL_ID_MISMATCH", "physical cell ID is invalid");
  }
  return physicalCellId;
}

function corruptState(label: string, cause?: unknown): never {
  throw new HostContractError("CORRUPT_STATE", label, { cause });
}

export class AuditCellKernel {
  readonly #storage: TransactionalStoragePort;
  readonly #route: CellRoutePort;
  readonly #checkpointTrust: AuditCheckpointTrust;
  readonly #clock: () => number;

  /**
   * checkpointTrust is the pinned checkpoint signer keys from the trusted
   * host; with none, checkpoint and prune commands are refused. clock is the
   * host clock: authority validity and the future bound of event timestamps
   * are judged at its time, not at the `now` a caller supplies.
   */
  constructor(
    state: DurableObjectStatePort,
    route: CellRoutePort,
    checkpointTrust: AuditCheckpointTrust = [],
    clock: () => number = Date.now,
  ) {
    this.#storage = transactionalStorage(state);
    this.#route = route;
    this.#checkpointTrust = checkpointTrust;
    this.#clock = clock;
  }

  #trustedTime(): number {
    const now = this.#clock();
    if (!Number.isSafeInteger(now) || now < 0) {
      throw new HostContractError(
        "INVALID_AGGREGATE_OUTPUT",
        "host transaction time must be a non-negative safe integer",
      );
    }
    return now;
  }

  async initialize(initialization: CreateAuditStateInput): Promise<InitializationResult> {
    const initializationSnapshot = cloneBoundary(initialization, "initialization input");
    const candidate = createAuditState(initializationSnapshot);
    await validateAuditState(candidate);
    const initializationDigest = await digestStructuredValue(
      "circulusd.state-app.audit-initialization",
      1,
      initializationSnapshot,
    );
    const cellName = auditCellName(candidate.tenantId);
    const physicalCellId = currentPhysicalCellId(this.#route, cellName);
    const candidateAnchor: StoredAuditAnchor = {
      formatVersion: AUDIT_STORAGE_FORMAT_VERSION,
      aggregateKind: "audit",
      initializationDigest,
      cellName,
      physicalCellId,
      schemaVersion: CONTROL_STATE_SCHEMA_VERSION,
      tenantId: candidate.tenantId,
    };
    const candidateHead: StoredAuditHead = {
      formatVersion: AUDIT_STORAGE_FORMAT_VERSION,
      aggregateKind: "audit",
      initializationDigest,
      cellName,
      physicalCellId,
      schemaVersion: CONTROL_STATE_SCHEMA_VERSION,
      tenantId: candidate.tenantId,
      sequence: 0,
      headHash: AUDIT_GENESIS_HASH,
      lastTimestamp: null,
      entriesEncodedBytes: 0,
      receiptsEncodedBytes: 0,
      stateEncodedBytes: lifetimeStateEncodedBytes(
        candidate.tenantId,
        0,
        AUDIT_GENESIS_HASH,
        0,
        0,
      ),
      entriesItems: 0,
      receiptsItems: 0,
      stateItems: EMPTY_AUDIT_LIFETIME_STATE_ITEMS,
    };

    const result = await this.#transact(async (transaction) => {
      const anchor = await this.#readAnchor(transaction);
      const existing = await this.#readHead(transaction);
      if (anchor === undefined && existing === undefined) {
        if (await transaction.get<unknown>(AUDIT_RETENTION_KEY) !== undefined) {
          corruptState("stored audit durable header is incomplete");
        }
        await transaction.put(AUDIT_ANCHOR_KEY, candidateAnchor);
        await transaction.put(AUDIT_HEAD_KEY, candidateHead);
        return { version: 0, replayed: false } satisfies InitializationResult;
      }
      if (anchor === undefined || existing === undefined) {
        corruptState("stored audit durable header is incomplete");
      }
      this.#assertAnchorMatchesHead(anchor, existing);
      const cache = new Map<number, StoredAuditEntry>();
      const retention = await this.#loadRetention(transaction, existing, cache);
      await this.#assertHeadEdge(transaction, existing, retention, cache);
      if (existing.initializationDigest !== initializationDigest) {
        throw new HostContractError(
          "INITIALIZATION_CONFLICT",
          "audit cell was initialized with a different canonical digest",
        );
      }
      return {
        version: existing.sequence,
        replayed: true,
      } satisfies InitializationResult;
    });
    return cloneBoundary(result, "initialization result");
  }

  async execute(command: AuditCommand): Promise<CommittedCommandResult<AuditCommandOutcome>> {
    const commandSnapshot = cloneBoundary(command, "command input");
    const result = await this.#transact(async (transaction) => {
      const head = await this.#loadInitialized(transaction);
      const cache = new Map<number, StoredAuditEntry>();
      const retention = await this.#loadRetention(transaction, head, cache);
      await this.#assertHeadEdge(transaction, head, retention, cache);
      const prepared = await prepareAuditCommand(
        head.tenantId,
        commandSnapshot,
        this.#checkpointTrust,
        this.#trustedTime(),
      );
      const appendHead = {
        tenantId: head.tenantId,
        sequence: head.sequence,
        headHash: head.headHash,
        retentionThroughSequence: retention.throughSequence,
      };
      const index = await this.#readCommandIndex(
        transaction,
        prepared.commandId,
        head.sequence,
        retention.throughSequence,
      );

      if (index !== undefined) {
        const stored = await this.#readEntry(transaction, index.committedSequence, cache);
        await this.#validateEntryWithPredecessor(
          transaction,
          head.tenantId,
          retention,
          index.committedSequence,
          stored,
          cache,
        );
        if (stored.receipt.commandId !== prepared.commandId) {
          corruptState("stored audit command index disagrees with its receipt");
        }
        const replayed = await applyPreparedAuditCommand(
          appendHead,
          prepared,
          stored.receipt,
          null,
          this.#checkpointTrust,
        );
        if (!replayed.replayed) {
          corruptState("stored audit replay unexpectedly produced an append");
        }
        return {
          outcome: cloneBoundary(replayed.outcome, "aggregate outcome"),
          version: head.sequence,
          replayed: true,
        } satisfies CommittedCommandResult<AuditCommandOutcome>;
      }

      const targets = prepared.maintenance === null
        ? null
        : auditMaintenanceTargets(prepared.maintenance);
      const throughStored = targets === null
        ? undefined
        : await this.#retainedEntry(transaction, head, retention, targets.through, cache);
      const checkpointStored = targets === null
        ? undefined
        : await this.#retainedEntry(transaction, head, retention, targets.checkpoint, cache);
      const applied = await applyPreparedAuditCommand(
        appendHead,
        prepared,
        undefined,
        targets === null
          ? null
          : { through: throughStored?.entry, checkpoint: checkpointStored?.entry },
        this.#checkpointTrust,
      );
      if (applied.replayed) {
        corruptState("new audit command unexpectedly replayed");
      }
      const entryEncodedBytes = encodeCanonicalCbor(applied.entry).byteLength;
      const receiptEncodedBytes = encodeCanonicalCbor(applied.receipt).byteLength;
      const entriesEncodedBytes = head.entriesEncodedBytes + entryEncodedBytes;
      const receiptsEncodedBytes = head.receiptsEncodedBytes + receiptEncodedBytes;
      const entriesItems = head.entriesItems + normalizedItemCount(applied.entry);
      const receiptsItems = head.receiptsItems + normalizedItemCount(applied.receipt);
      const stateItems = EMPTY_AUDIT_LIFETIME_STATE_ITEMS + entriesItems + receiptsItems;
      if (
        !Number.isSafeInteger(entriesEncodedBytes) ||
        !Number.isSafeInteger(receiptsEncodedBytes) ||
        !Number.isSafeInteger(entriesItems) ||
        !Number.isSafeInteger(receiptsItems) ||
        !Number.isSafeInteger(stateItems)
      ) {
        throw new HostContractError(
          "INVALID_AGGREGATE_OUTPUT",
          "audit lifetime size accounting overflowed",
        );
      }
      const stateEncodedBytes = lifetimeStateEncodedBytes(
        head.tenantId,
        applied.entry.sequence,
        applied.entry.hash,
        entriesEncodedBytes,
        receiptsEncodedBytes,
      );

      let nextRetention = retention;
      if (prepared.maintenance?.kind === "checkpoint") {
        nextRetention = {
          ...retention,
          latestCheckpoint: {
            sequence: applied.entry.sequence,
            throughSequence: prepared.maintenance.checkpoint.throughSequence,
            throughHash: prepared.maintenance.checkpoint.throughHash,
          },
        };
      }
      if (applied.retention !== null) {
        if (throughStored === undefined) {
          corruptState("audit prune lost its through entry");
        }
        nextRetention = {
          ...retention,
          throughSequence: applied.retention.throughSequence,
          throughHash: applied.retention.throughHash,
          entriesEncodedBytes: throughStored.entriesEncodedBytes,
          receiptsEncodedBytes: throughStored.receiptsEncodedBytes,
          entriesItems: throughStored.entriesItems,
          receiptsItems: throughStored.receiptsItems,
          pruneSequence: applied.entry.sequence,
        };
      }

      const usage = retainedUsage(
        head.tenantId,
        {
          sequence: applied.entry.sequence,
          headHash: applied.entry.hash,
          entriesEncodedBytes,
          receiptsEncodedBytes,
          entriesItems,
          receiptsItems,
        },
        nextRetention,
      );
      const limitBytes = auditStateLimitBytes(prepared);
      if (usage.encodedBytes > limitBytes) {
        controlError(
          "RESOURCE_EXHAUSTED",
          `the retained audit segment would exceed its ${limitBytes}-byte limit; checkpoint and prune it`,
        );
      }
      const limitItems = prepared.maintenance === null
        ? AUDIT_APPEND_MAX_STATE_ITEMS
        : AUDIT_MAXIMUM_STATE_ITEMS;
      if (usage.items > limitItems) {
        controlError(
          "RESOURCE_EXHAUSTED",
          `the retained audit segment would exceed its ${limitItems}-item limit; checkpoint and prune it`,
        );
      }

      const storedEntry: StoredAuditEntry = {
        formatVersion: AUDIT_STORAGE_FORMAT_VERSION,
        entry: cloneBoundary(applied.entry, "audit entry"),
        receipt: cloneBoundary(applied.receipt, "audit receipt"),
        entriesEncodedBytes,
        receiptsEncodedBytes,
        stateEncodedBytes,
        entriesItems,
        receiptsItems,
        stateItems,
      };
      await this.#validateStoredEntry(
        head.tenantId,
        applied.entry.sequence,
        storedEntry,
        headPoint(head),
      );
      const nextHead: StoredAuditHead = {
        ...head,
        sequence: applied.entry.sequence,
        headHash: applied.entry.hash,
        lastTimestamp: applied.entry.event.timestamp,
        entriesEncodedBytes,
        receiptsEncodedBytes,
        stateEncodedBytes,
        entriesItems,
        receiptsItems,
        stateItems,
      };
      const commandIndex: StoredAuditCommandIndex = {
        formatVersion: AUDIT_STORAGE_FORMAT_VERSION,
        commandId: prepared.commandId,
        committedSequence: applied.entry.sequence,
      };

      if (applied.retention !== null) {
        await this.#deletePrunedPrefix(
          transaction,
          head,
          retention,
          applied.retention.throughSequence,
          cache,
        );
      }
      await transaction.put(sequenceKey(applied.entry.sequence), storedEntry);
      await transaction.put(commandKey(prepared.commandId), commandIndex);
      await transaction.put(commandCopyKey(prepared.commandId), commandIndex);
      if (nextRetention !== retention) {
        await transaction.put(AUDIT_RETENTION_KEY, nextRetention);
      }
      await transaction.put(AUDIT_HEAD_KEY, nextHead);
      return {
        outcome: cloneBoundary(applied.outcome, "aggregate outcome"),
        version: applied.entry.sequence,
        replayed: false,
      } satisfies CommittedCommandResult<AuditCommandOutcome>;
    });
    return cloneBoundary(result, "committed command result");
  }

  async read(
    afterSequenceInput: number,
    limitInput: number,
    authority: Parameters<typeof validateAuditReadRequest>[3],
    now: number,
  ): Promise<AuditReadResult> {
    const input = cloneBoundary(
      { afterSequenceInput, limitInput, authority, now },
      "read input",
    );
    const result = await this.#transact(async (transaction): Promise<AuditReadResult> => {
      const head = await this.#loadInitialized(transaction);
      const cache = new Map<number, StoredAuditEntry>();
      const retention = await this.#loadRetention(transaction, head, cache);
      await this.#assertHeadEdge(transaction, head, retention, cache);
      const { afterSequence, limit } = validateAuditReadRequest(
        head.tenantId,
        input.afterSequenceInput,
        input.limitInput,
        input.authority,
        this.#trustedTime(),
      );
      if (afterSequence < retention.throughSequence) {
        return { kind: "pruned", retention: retentionBase(retention) };
      }
      const entries: AuditEntry[] = [];
      if (afterSequence < head.sequence) {
        const firstSequence = afterSequence + 1;
        const lastSequence = Math.min(head.sequence, afterSequence + limit);
        let previous = await this.#predecessor(
          transaction,
          head.tenantId,
          retention,
          firstSequence,
          cache,
        );
        for (let sequence = firstSequence; sequence <= lastSequence; sequence += 1) {
          const stored = await this.#readEntry(transaction, sequence, cache);
          await this.#validateStoredEntry(head.tenantId, sequence, stored, previous);
          entries.push(cloneBoundary(stored.entry, "stored audit entry"));
          previous = entryPoint(stored);
        }
      }
      return { kind: "entries", retention: retentionBase(retention), entries };
    });
    return cloneBoundary(result, "read result");
  }

  async status(
    authority: Parameters<typeof validateAuditStatusRequest>[1],
    now: number,
  ): Promise<AuditStatus> {
    const input = cloneBoundary({ authority, now }, "status input");
    const result = await this.#transact(async (transaction): Promise<AuditStatus> => {
      const head = await this.#loadInitialized(transaction);
      const cache = new Map<number, StoredAuditEntry>();
      const retention = await this.#loadRetention(transaction, head, cache);
      await this.#assertHeadEdge(transaction, head, retention, cache);
      validateAuditStatusRequest(head.tenantId, input.authority, this.#trustedTime());
      const usage = retainedUsage(head.tenantId, head, retention);
      return {
        sequence: head.sequence,
        headHash: head.headHash,
        retention: retentionBase(retention),
        retainedEntries: usage.retainedEntries,
        latestCheckpoint: retention.latestCheckpoint === null
          ? null
          : { ...retention.latestCheckpoint },
        capacity: {
          encodedBytes: usage.encodedBytes,
          appendLimitEncodedBytes: AUDIT_APPEND_MAX_STATE_BYTES,
          maximumEncodedBytes: AUDIT_STATE_MAX_BYTES,
          items: usage.items,
          appendLimitItems: AUDIT_APPEND_MAX_STATE_ITEMS,
          maximumItems: AUDIT_MAXIMUM_STATE_ITEMS,
          pressure: capacityPressure(usage),
        },
      };
    });
    return cloneBoundary(result, "status result");
  }

  async #loadInitialized(transaction: TransactionPort): Promise<StoredAuditHead> {
    const anchor = await this.#readAnchor(transaction);
    const head = await this.#readHead(transaction);
    if (anchor === undefined && head === undefined) {
      throw new HostContractError("NOT_INITIALIZED", "audit cell is not initialized");
    }
    if (anchor === undefined || head === undefined) {
      corruptState("stored audit durable header is incomplete");
    }
    this.#assertAnchorMatchesHead(anchor, head);
    return head;
  }

  async #readAnchor(
    transaction: TransactionPort,
  ): Promise<StoredAuditAnchor | undefined> {
    const stored = await transaction.get<unknown>(AUDIT_ANCHOR_KEY);
    if (stored === undefined) {
      return undefined;
    }
    const candidate = exactStoredRecord(
      cloneStoredValue(stored, "stored audit anchor"),
      [
        "aggregateKind",
        "cellName",
        "formatVersion",
        "initializationDigest",
        "physicalCellId",
        "schemaVersion",
        "tenantId",
      ],
      "stored audit anchor",
    );
    if (
      candidate.formatVersion !== AUDIT_STORAGE_FORMAT_VERSION ||
      candidate.aggregateKind !== "audit" ||
      !isDigest(candidate.initializationDigest) ||
      candidate.schemaVersion !== CONTROL_STATE_SCHEMA_VERSION ||
      typeof candidate.tenantId !== "string" ||
      typeof candidate.cellName !== "string" ||
      typeof candidate.physicalCellId !== "string"
    ) {
      corruptState("stored audit anchor metadata is invalid");
    }
    return candidate as unknown as StoredAuditAnchor;
  }

  #assertAnchorMatchesHead(
    anchor: StoredAuditAnchor,
    head: StoredAuditHead,
  ): void {
    if (
      anchor.initializationDigest !== head.initializationDigest ||
      anchor.cellName !== head.cellName ||
      anchor.physicalCellId !== head.physicalCellId ||
      anchor.schemaVersion !== head.schemaVersion ||
      anchor.tenantId !== head.tenantId
    ) {
      corruptState("stored audit headers disagree");
    }
  }

  async #readHead(transaction: TransactionPort): Promise<StoredAuditHead | undefined> {
    const stored = await transaction.get<unknown>(AUDIT_HEAD_KEY);
    if (stored === undefined) {
      return undefined;
    }
    const candidate = exactStoredRecord(
      cloneStoredValue(stored, "stored audit head"),
      [
        "aggregateKind",
        "cellName",
        "entriesEncodedBytes",
        "entriesItems",
        "formatVersion",
        "headHash",
        "initializationDigest",
        "lastTimestamp",
        "physicalCellId",
        "receiptsEncodedBytes",
        "receiptsItems",
        "schemaVersion",
        "sequence",
        "stateEncodedBytes",
        "stateItems",
        "tenantId",
      ],
      "stored audit head",
    );
    if (
      candidate.formatVersion !== AUDIT_STORAGE_FORMAT_VERSION ||
      candidate.aggregateKind !== "audit" ||
      !isDigest(candidate.initializationDigest) ||
      candidate.schemaVersion !== CONTROL_STATE_SCHEMA_VERSION ||
      typeof candidate.tenantId !== "string" ||
      !checkedNonNegativeInteger(candidate.sequence) ||
      !isDigest(candidate.headHash) ||
      (candidate.lastTimestamp !== null &&
        !checkedNonNegativeInteger(candidate.lastTimestamp)) ||
      !checkedNonNegativeInteger(candidate.entriesEncodedBytes) ||
      !checkedNonNegativeInteger(candidate.receiptsEncodedBytes) ||
      !checkedNonNegativeInteger(candidate.stateEncodedBytes) ||
      !checkedNonNegativeInteger(candidate.entriesItems) ||
      !checkedNonNegativeInteger(candidate.receiptsItems) ||
      !checkedNonNegativeInteger(candidate.stateItems) ||
      typeof candidate.cellName !== "string" ||
      typeof candidate.physicalCellId !== "string"
    ) {
      corruptState("stored audit head metadata is invalid");
    }
    const head = candidate as unknown as StoredAuditHead;
    try {
      createAuditState({ tenantId: head.tenantId });
    } catch (error) {
      corruptState("stored audit tenant identity is invalid", error);
    }
    let expectedInitializationDigest: Digest;
    try {
      expectedInitializationDigest = await digestStructuredValue(
        "circulusd.state-app.audit-initialization",
        1,
        { tenantId: head.tenantId },
      );
    } catch (error) {
      corruptState("stored audit initialization cannot be verified", error);
    }
    if (head.initializationDigest !== expectedInitializationDigest) {
      corruptState("stored audit initialization digest is invalid");
    }
    const expectedCellName = auditCellName(head.tenantId);
    if (
      head.cellName !== expectedCellName ||
      textEncoder.encode(head.cellName).byteLength > MAX_CELL_NAME_BYTES ||
      head.physicalCellId.length === 0 ||
      textEncoder.encode(head.physicalCellId).byteLength > MAX_PHYSICAL_ID_BYTES
    ) {
      corruptState("stored audit cell route metadata is invalid");
    }
    const physicalCellId = currentPhysicalCellId(this.#route, expectedCellName);
    if (head.physicalCellId !== physicalCellId) {
      throw new HostContractError(
        "CELL_ID_MISMATCH",
        "stored audit aggregate is bound to a different physical cell",
      );
    }
    if (
      (head.sequence === 0 &&
        (head.headHash !== AUDIT_GENESIS_HASH ||
          head.lastTimestamp !== null ||
          head.entriesEncodedBytes !== 0 ||
          head.receiptsEncodedBytes !== 0 ||
          head.entriesItems !== 0 ||
          head.receiptsItems !== 0)) ||
      (head.sequence > 0 && head.lastTimestamp === null)
    ) {
      corruptState("stored audit head sequence metadata is inconsistent");
    }
    let expectedStateEncodedBytes: number;
    try {
      expectedStateEncodedBytes = lifetimeStateEncodedBytes(
        head.tenantId,
        head.sequence,
        head.headHash,
        head.entriesEncodedBytes,
        head.receiptsEncodedBytes,
      );
    } catch (error) {
      corruptState("stored audit size metadata cannot be verified", error);
    }
    if (
      head.stateEncodedBytes !== expectedStateEncodedBytes ||
      head.stateItems !==
        EMPTY_AUDIT_LIFETIME_STATE_ITEMS + head.entriesItems + head.receiptsItems
    ) {
      corruptState("stored audit size metadata is invalid");
    }
    return head;
  }

  async #loadRetention(
    transaction: TransactionPort,
    head: StoredAuditHead,
    cache: Map<number, StoredAuditEntry>,
  ): Promise<StoredAuditRetention> {
    const stored = await transaction.get<unknown>(AUDIT_RETENTION_KEY);
    if (stored === undefined) {
      return GENESIS_STORED_RETENTION;
    }
    const candidate = exactStoredRecord(
      cloneStoredValue(stored, "stored audit retention"),
      [
        "entriesEncodedBytes",
        "entriesItems",
        "formatVersion",
        "latestCheckpoint",
        "pruneSequence",
        "receiptsEncodedBytes",
        "receiptsItems",
        "throughHash",
        "throughSequence",
      ],
      "stored audit retention",
    );
    const through = candidate.throughSequence;
    if (
      candidate.formatVersion !== AUDIT_STORAGE_FORMAT_VERSION ||
      !checkedNonNegativeInteger(through) ||
      !isDigest(candidate.throughHash) ||
      !checkedNonNegativeInteger(candidate.entriesEncodedBytes) ||
      !checkedNonNegativeInteger(candidate.receiptsEncodedBytes) ||
      !checkedNonNegativeInteger(candidate.entriesItems) ||
      !checkedNonNegativeInteger(candidate.receiptsItems) ||
      (candidate.pruneSequence !== null &&
        !checkedNonNegativeInteger(candidate.pruneSequence)) ||
      through > head.sequence
    ) {
      corruptState("stored audit retention metadata is invalid");
    }
    if (
      through === 0 &&
      (candidate.throughHash !== AUDIT_GENESIS_HASH ||
        candidate.entriesEncodedBytes !== 0 ||
        candidate.receiptsEncodedBytes !== 0 ||
        candidate.entriesItems !== 0 ||
        candidate.receiptsItems !== 0 ||
        candidate.pruneSequence !== null)
    ) {
      corruptState("stored audit retention genesis point is inconsistent");
    }
    const retention = candidate as unknown as StoredAuditRetention;
    if (retention.pruneSequence !== null) {
      const prune = await this.#maintenanceEntry(
        transaction,
        head,
        retention,
        retention.pruneSequence,
        cache,
      );
      if (
        prune?.kind !== "prune" ||
        prune.throughSequence !== through ||
        prune.throughHash !== retention.throughHash
      ) {
        corruptState("stored audit retention disagrees with its prune entry");
      }
    } else if (through !== 0) {
      corruptState("stored audit retention has no prune entry");
    }
    const latest = candidate.latestCheckpoint;
    if (latest !== null) {
      const summary = exactStoredRecord(
        latest,
        ["sequence", "throughHash", "throughSequence"],
        "stored audit latest checkpoint",
      );
      if (
        !checkedNonNegativeInteger(summary.sequence) ||
        !checkedNonNegativeInteger(summary.throughSequence) ||
        !isDigest(summary.throughHash)
      ) {
        corruptState("stored audit latest checkpoint is invalid");
      }
      const checkpoint = await this.#maintenanceEntry(
        transaction,
        head,
        retention,
        summary.sequence,
        cache,
      );
      if (
        checkpoint?.kind !== "checkpoint" ||
        checkpoint.checkpoint.throughSequence !== summary.throughSequence ||
        checkpoint.checkpoint.throughHash !== summary.throughHash
      ) {
        corruptState("stored audit latest checkpoint disagrees with its entry");
      }
    }
    return retention;
  }

  /** Reads a retained checkpoint or prune entry and parses its record. */
  async #maintenanceEntry(
    transaction: TransactionPort,
    head: StoredAuditHead,
    retention: StoredAuditRetention,
    sequence: number,
    cache: Map<number, StoredAuditEntry>,
  ) {
    const stored = await this.#retainedEntry(transaction, head, retention, sequence, cache);
    if (stored === undefined) {
      corruptState(`stored audit retention entry ${sequence} is not retained`);
    }
    try {
      return auditMaintenanceRecord(stored.entry);
    } catch (error) {
      corruptState(`stored audit retention entry ${sequence} is invalid`, error);
    }
  }

  /**
   * Reads and self-validates a retained entry, or returns undefined when the
   * sequence is pruned, beyond the head, or null.
   */
  async #retainedEntry(
    transaction: TransactionPort,
    head: StoredAuditHead,
    retention: StoredAuditRetention,
    sequence: number | null,
    cache: Map<number, StoredAuditEntry>,
  ): Promise<StoredAuditEntry | undefined> {
    if (
      sequence === null ||
      sequence <= retention.throughSequence ||
      sequence > head.sequence
    ) {
      return undefined;
    }
    const stored = await this.#readEntry(transaction, sequence, cache);
    await this.#validateStoredEntryContents(head.tenantId, sequence, stored);
    return stored;
  }

  async #deletePrunedPrefix(
    transaction: TransactionPort,
    head: StoredAuditHead,
    retention: StoredAuditRetention,
    throughSequence: number,
    cache: Map<number, StoredAuditEntry>,
  ): Promise<void> {
    let previous = retentionPoint(retention);
    for (
      let sequence = retention.throughSequence + 1;
      sequence <= throughSequence;
      sequence += 1
    ) {
      const stored = await this.#readEntry(transaction, sequence, cache);
      await this.#validateStoredEntry(head.tenantId, sequence, stored, previous);
      const commandId = stored.receipt.commandId;
      const index = await this.#readCommandIndex(
        transaction,
        commandId,
        head.sequence,
        retention.throughSequence,
      );
      if (index?.committedSequence !== sequence) {
        corruptState(`stored audit command index of entry ${sequence} is invalid`);
      }
      await transaction.delete(sequenceKey(sequence));
      await transaction.delete(commandKey(commandId));
      await transaction.delete(commandCopyKey(commandId));
      cache.delete(sequence);
      previous = entryPoint(stored);
    }
  }

  async #readEntry(
    transaction: TransactionPort,
    sequence: number,
    cache: Map<number, StoredAuditEntry>,
  ): Promise<StoredAuditEntry> {
    const cached = cache.get(sequence);
    if (cached !== undefined) {
      return cached;
    }
    const stored = await transaction.get<unknown>(sequenceKey(sequence));
    if (stored === undefined) {
      corruptState(`stored audit entry ${sequence} is missing`);
    }
    const candidate = exactStoredRecord(
      cloneStoredValue(stored, `stored audit entry ${sequence}`),
      [
        "entriesEncodedBytes",
        "entriesItems",
        "entry",
        "formatVersion",
        "receipt",
        "receiptsEncodedBytes",
        "receiptsItems",
        "stateEncodedBytes",
        "stateItems",
      ],
      `stored audit entry ${sequence}`,
    );
    if (
      candidate.formatVersion !== AUDIT_STORAGE_FORMAT_VERSION ||
      !checkedNonNegativeInteger(candidate.entriesEncodedBytes) ||
      !checkedNonNegativeInteger(candidate.receiptsEncodedBytes) ||
      !checkedNonNegativeInteger(candidate.stateEncodedBytes) ||
      !checkedNonNegativeInteger(candidate.entriesItems) ||
      !checkedNonNegativeInteger(candidate.receiptsItems) ||
      !checkedNonNegativeInteger(candidate.stateItems)
    ) {
      corruptState(`stored audit entry ${sequence} metadata is invalid`);
    }
    const result = candidate as unknown as StoredAuditEntry;
    cache.set(sequence, result);
    return result;
  }

  /**
   * An index names a retained entry: a prune deletes the indexes of the
   * entries it removes, so an index at or below the retention base is corrupt.
   */
  async #readCommandIndex(
    transaction: TransactionPort,
    commandId: string,
    maximumSequence: number,
    retentionThroughSequence: number,
  ): Promise<StoredAuditCommandIndex | undefined> {
    const stored = await transaction.get<unknown>(commandKey(commandId));
    const storedCopy = await transaction.get<unknown>(commandCopyKey(commandId));
    if (stored === undefined && storedCopy === undefined) {
      return undefined;
    }
    if (stored === undefined || storedCopy === undefined) {
      corruptState("stored audit command index copies are incomplete");
    }
    const indexes: StoredAuditCommandIndex[] = [];
    for (const [value, label] of [
      [stored, "stored audit command index"],
      [storedCopy, "stored audit command index copy"],
    ] as const) {
      const candidate = exactStoredRecord(
        cloneStoredValue(value, label),
        ["commandId", "committedSequence", "formatVersion"],
        label,
      );
      if (
        candidate.formatVersion !== AUDIT_STORAGE_FORMAT_VERSION ||
        candidate.commandId !== commandId ||
        !checkedNonNegativeInteger(candidate.committedSequence) ||
        candidate.committedSequence <= retentionThroughSequence ||
        candidate.committedSequence < 1 ||
        candidate.committedSequence > maximumSequence
      ) {
        corruptState(`${label} is invalid`);
      }
      indexes.push(candidate as unknown as StoredAuditCommandIndex);
    }
    const [index, indexCopy] = indexes;
    if (
      index === undefined ||
      indexCopy === undefined ||
      index.committedSequence !== indexCopy.committedSequence
    ) {
      corruptState("stored audit command index copies disagree");
    }
    return index;
  }

  async #validateStoredEntryContents(
    tenantId: string,
    expectedSequence: number,
    stored: StoredAuditEntry,
  ): Promise<void> {
    try {
      await validateAuditEntryReceipt(
        tenantId,
        expectedSequence,
        (stored.entry as AuditEntry).previousHash,
        stored.entry,
        stored.receipt,
      );
      const entry = stored.entry;
      const stateEncodedBytes = lifetimeStateEncodedBytes(
        tenantId,
        expectedSequence,
        entry.hash,
        stored.entriesEncodedBytes,
        stored.receiptsEncodedBytes,
      );
      const entryItems = normalizedItemCount(entry);
      const receiptItems = normalizedItemCount(stored.receipt);
      if (
        stored.entriesEncodedBytes < encodeCanonicalCbor(entry).byteLength ||
        stored.receiptsEncodedBytes < encodeCanonicalCbor(stored.receipt).byteLength ||
        stored.stateEncodedBytes !== stateEncodedBytes ||
        stored.entriesItems < entryItems ||
        stored.receiptsItems < receiptItems ||
        stored.stateItems !==
          EMPTY_AUDIT_LIFETIME_STATE_ITEMS + stored.entriesItems + stored.receiptsItems
      ) {
        corruptState(`stored audit entry ${expectedSequence} size metadata is invalid`);
      }
    } catch (error) {
      if (error instanceof HostContractError) {
        throw error;
      }
      corruptState(`stored audit entry ${expectedSequence} is invalid`, error);
    }
  }

  async #validateStoredEntry(
    tenantId: string,
    expectedSequence: number,
    stored: StoredAuditEntry,
    previous: AuditChainPoint,
  ): Promise<void> {
    try {
      if (previous.sequence !== expectedSequence - 1) {
        corruptState(`stored audit entry ${expectedSequence} has no predecessor`);
      }
      await validateAuditEntryReceipt(
        tenantId,
        expectedSequence,
        previous.hash,
        stored.entry,
        stored.receipt,
      );
      const entryEncodedBytes = encodeCanonicalCbor(stored.entry).byteLength;
      const receiptEncodedBytes = encodeCanonicalCbor(stored.receipt).byteLength;
      const entryItems = normalizedItemCount(stored.entry);
      const receiptItems = normalizedItemCount(stored.receipt);
      if (
        stored.entriesEncodedBytes !== previous.entriesEncodedBytes + entryEncodedBytes ||
        stored.receiptsEncodedBytes !== previous.receiptsEncodedBytes + receiptEncodedBytes ||
        stored.entriesItems !== previous.entriesItems + entryItems ||
        stored.receiptsItems !== previous.receiptsItems + receiptItems ||
        stored.stateItems !==
          EMPTY_AUDIT_LIFETIME_STATE_ITEMS + stored.entriesItems + stored.receiptsItems ||
        stored.stateEncodedBytes !== lifetimeStateEncodedBytes(
          tenantId,
          expectedSequence,
          stored.entry.hash,
          stored.entriesEncodedBytes,
          stored.receiptsEncodedBytes,
        )
      ) {
        corruptState(`stored audit entry ${expectedSequence} size chain is invalid`);
      }
    } catch (error) {
      if (error instanceof HostContractError) {
        throw error;
      }
      corruptState(`stored audit entry ${expectedSequence} is invalid`, error);
    }
  }

  /**
   * The chain point before sequence: the retention base when sequence is the
   * first retained entry, otherwise the self-validated retained predecessor.
   */
  async #predecessor(
    transaction: TransactionPort,
    tenantId: string,
    retention: StoredAuditRetention,
    sequence: number,
    cache: Map<number, StoredAuditEntry>,
  ): Promise<AuditChainPoint> {
    const previousSequence = sequence - 1;
    if (previousSequence === retention.throughSequence) {
      return retentionPoint(retention);
    }
    if (previousSequence < retention.throughSequence) {
      corruptState(`stored audit entry ${sequence} is pruned`);
    }
    const previous = await this.#readEntry(transaction, previousSequence, cache);
    await this.#validateStoredEntryContents(tenantId, previousSequence, previous);
    return entryPoint(previous);
  }

  async #validateEntryWithPredecessor(
    transaction: TransactionPort,
    tenantId: string,
    retention: StoredAuditRetention,
    expectedSequence: number,
    stored: StoredAuditEntry,
    cache: Map<number, StoredAuditEntry>,
  ): Promise<void> {
    const previous = await this.#predecessor(
      transaction,
      tenantId,
      retention,
      expectedSequence,
      cache,
    );
    await this.#validateStoredEntry(tenantId, expectedSequence, stored, previous);
  }

  async #assertHeadEdge(
    transaction: TransactionPort,
    head: StoredAuditHead,
    retention: StoredAuditRetention,
    cache: Map<number, StoredAuditEntry>,
  ): Promise<void> {
    if (head.sequence === 0) {
      return;
    }
    if (head.sequence <= retention.throughSequence) {
      corruptState("stored audit head is not retained");
    }
    const stored = await this.#readEntry(transaction, head.sequence, cache);
    await this.#validateEntryWithPredecessor(
      transaction,
      head.tenantId,
      retention,
      head.sequence,
      stored,
      cache,
    );
    if (
      stored.entry.hash !== head.headHash ||
      stored.entry.event.timestamp !== head.lastTimestamp ||
      stored.entriesEncodedBytes !== head.entriesEncodedBytes ||
      stored.receiptsEncodedBytes !== head.receiptsEncodedBytes ||
      stored.stateEncodedBytes !== head.stateEncodedBytes ||
      stored.entriesItems !== head.entriesItems ||
      stored.receiptsItems !== head.receiptsItems ||
      stored.stateItems !== head.stateItems
    ) {
      corruptState("stored audit head disagrees with the chain edge");
    }
  }

  async #transact<Result>(
    callback: (transaction: TransactionPort) => Promise<Result>,
  ): Promise<Result> {
    let callbackInvocations = 0;
    let callbackCompletions = 0;
    const result = await this.#storage.transaction(async (candidateTransaction) => {
      callbackInvocations += 1;
      const transaction = checkedTransaction(candidateTransaction);
      const callbackResult = await callback(transaction);
      callbackCompletions += 1;
      return callbackResult;
    });
    if (callbackInvocations === 0 || callbackCompletions !== callbackInvocations) {
      throw new HostContractError(
        "STORAGE_CONTRACT",
        "storage transaction returned without a completed callback",
      );
    }
    return result;
  }
}
