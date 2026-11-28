import {
  decodeCanonicalCbor,
  digestBytes,
  encodeCanonicalCbor,
  isDigest,
  type Digest,
} from "@circulusd/protocol-types";

import {
  WORKSPACE_HOT_RETENTION,
  type ApplyWorkspaceCommandResult,
  type WorkspaceAggregateState,
  type WorkspaceApplyContext,
  type WorkspaceArchiveAnchor,
  type WorkspaceArchiveEntry,
  type WorkspaceArchivePort,
  type WorkspaceCommand,
  type WorkspaceCommandOutcome,
} from "../workspace/types.ts";
import { HostContractError, type TransactionPort } from "./contracts.ts";
import type { AggregateTransactionCompanion } from "./kernel.ts";
import { SessionHistoryIndex } from "./session-history-index.ts";

const PREFIX = "circulusd.state-app.workspace-archive.v1.";
export const WORKSPACE_ARCHIVE_INDEX_PREFIX = `${PREFIX}index.`;
export const WORKSPACE_ARCHIVE_ROW_PREFIX = `${PREFIX}row.`;
const CHUNK_BYTES = 1_048_576;
// An archived row was part of a hot record before it moved, so the hot record
// limits bound it as well.
const MAX_ROW_BYTES = 4 * CHUNK_BYTES;
const MAX_ROW_ITEMS = 100_000;
const MAX_ROW_DEPTH = 72;
// Index values are content digests of rows. These two sentinels can never be a
// SHA-256 output in practice and carry no row: a reserved ID, and an invocation
// that moved back into hot state.
const MARKER_DIGEST: Digest = `sha256:${"0".repeat(63)}1`;
const RELEASED_DIGEST: Digest = `sha256:${"0".repeat(63)}2`;

function corrupt(message: string): never {
  throw new HostContractError("CORRUPT_STATE", `Workspace archive: ${message}`);
}

export function workspaceArchiveRowKey(digest: Digest, chunk: number | "header"): string {
  return `${WORKSPACE_ARCHIVE_ROW_PREFIX}${digest}.${chunk}`;
}

export function emptyWorkspaceArchiveAnchor(): WorkspaceArchiveAnchor {
  return { version: 1, root: null, nextNodeId: 1, size: 0 };
}

/**
 * Transaction-local Workspace archive over the authenticated history index.
 * Rows are content-addressed canonical CBOR; the index maps a logical key to a
 * row digest, so the anchor in the hot state authenticates every archived fact,
 * and absence from a verified leaf proves a key was never archived.
 */
export class WorkspaceArchive implements WorkspaceArchivePort {
  readonly #transaction: Pick<TransactionPort, "get">;
  readonly #index: SessionHistoryIndex;
  readonly #stagedRows = new Map<Digest, Uint8Array>();
  #failed = false;

  constructor(transaction: Pick<TransactionPort, "get">, anchor: WorkspaceArchiveAnchor) {
    this.#transaction = transaction;
    // Index pages are staged in the index until flush, so it never writes here.
    const readOnly: Pick<TransactionPort, "get" | "put"> = {
      get: (key) => transaction.get(key),
      put: () => Promise.reject(new TypeError("the Workspace archive writes only on flush")),
    };
    this.#index = new SessionHistoryIndex(readOnly, anchor, WORKSPACE_ARCHIVE_INDEX_PREFIX);
  }

  anchor(): WorkspaceArchiveAnchor {
    this.#assertHealthy();
    return this.#index.root();
  }

  async get(key: string): Promise<WorkspaceArchiveEntry | null> {
    const digest = await this.#guard(() => this.#index.get(key));
    if (digest === null) return null;
    if (digest === MARKER_DIGEST) return { kind: "marker" };
    if (digest === RELEASED_DIGEST) return { kind: "released" };
    return { kind: "row", value: await this.#guard(() => this.#readRow(digest)) };
  }

  async putRow(key: string, value: unknown): Promise<void> {
    await this.#guard(async () => {
      const bytes = encodeCanonicalCbor(value, {
        maxBytes: MAX_ROW_BYTES,
        maxDepth: MAX_ROW_DEPTH,
        maxItems: MAX_ROW_ITEMS,
      });
      const digest = await digestBytes(bytes);
      this.#stagedRows.set(digest, bytes);
      await this.#index.set(key, digest);
    });
  }

  async putMarker(key: string): Promise<void> {
    await this.#guard(() => this.#index.set(key, MARKER_DIGEST));
  }

  async release(key: string): Promise<void> {
    await this.#guard(() => this.#index.set(key, RELEASED_DIGEST));
  }

  /** Writes staged rows and index pages; rows already stored are not rewritten. */
  async flush(writer: Pick<TransactionPort, "get" | "put">): Promise<void> {
    this.#assertHealthy();
    for (const [digest, bytes] of this.#stagedRows) {
      if (await writer.get(workspaceArchiveRowKey(digest, "header")) !== undefined) continue;
      await writer.put(workspaceArchiveRowKey(digest, "header"), { encodedBytes: bytes.byteLength });
      for (let offset = 0; offset < bytes.byteLength; offset += CHUNK_BYTES) {
        await writer.put(
          workspaceArchiveRowKey(digest, offset / CHUNK_BYTES),
          bytes.slice(offset, Math.min(bytes.byteLength, offset + CHUNK_BYTES)),
        );
      }
    }
    for (const { key, value } of this.#index.pendingWrites()) await writer.put(key, value);
  }

  async #readRow(digest: Digest): Promise<unknown> {
    if (!isDigest(digest)) corrupt("index value is not a digest");
    let bytes = this.#stagedRows.get(digest);
    if (bytes === undefined) {
      const header = await this.#transaction.get<unknown>(workspaceArchiveRowKey(digest, "header"));
      if (
        typeof header !== "object" || header === null || Array.isArray(header) ||
        Object.keys(header).length !== 1 ||
        typeof (header as { encodedBytes?: unknown }).encodedBytes !== "number"
      ) {
        corrupt("indexed row header is missing or invalid");
      }
      const encodedBytes = (header as { encodedBytes: number }).encodedBytes;
      if (!Number.isSafeInteger(encodedBytes) || encodedBytes < 1 || encodedBytes > MAX_ROW_BYTES) {
        corrupt("indexed row header is invalid");
      }
      bytes = new Uint8Array(encodedBytes);
      for (let offset = 0; offset < encodedBytes; offset += CHUNK_BYTES) {
        const chunk = await this.#transaction.get<unknown>(
          workspaceArchiveRowKey(digest, offset / CHUNK_BYTES),
        );
        if (
          !(chunk instanceof Uint8Array) ||
          chunk.byteLength !== Math.min(CHUNK_BYTES, encodedBytes - offset)
        ) {
          corrupt("indexed row chunk is missing or invalid");
        }
        bytes.set(chunk, offset);
      }
      if (await digestBytes(bytes) !== digest) corrupt("indexed row digest mismatch");
    }
    try {
      return decodeCanonicalCbor(bytes, {
        maxBytes: MAX_ROW_BYTES,
        maxDepth: MAX_ROW_DEPTH,
        maxItems: MAX_ROW_ITEMS,
      });
    } catch {
      corrupt("indexed row is not bounded canonical CBOR");
    }
  }

  #assertHealthy(): void {
    if (this.#failed) corrupt("a failed archive operation requires transaction rollback");
  }

  async #guard<Value>(operation: () => Promise<Value>): Promise<Value> {
    this.#assertHealthy();
    try {
      return await operation();
    } catch (error) {
      this.#failed = true;
      throw error;
    }
  }
}

const archiveContextSources = new WeakMap<
  WorkspaceApplyContext,
  { readonly transaction: Pick<TransactionPort, "get">; readonly anchor: WorkspaceArchiveAnchor }
>();

function archiveContext(
  transaction: Pick<TransactionPort, "get">,
  anchor: WorkspaceArchiveAnchor,
  transactionTime: number,
  archiveMoveBudget: number,
): WorkspaceApplyContext {
  const context: WorkspaceApplyContext = {
    transactionTime,
    archive: new WorkspaceArchive(transaction, anchor),
    archiveMoveBudget,
  };
  archiveContextSources.set(context, { transaction, anchor });
  return context;
}

/**
 * Gives each Workspace command a fresh archive view over its transaction and
 * persists the staged archive rows and index pages with the hot record. When the
 * combined write set exceeds the transaction key budget, the command is applied
 * again with half the archive insertion budget: archiving can always wait.
 */
export const workspaceArchiveCompanion: AggregateTransactionCompanion<
  WorkspaceAggregateState,
  WorkspaceCommand,
  WorkspaceCommandOutcome,
  WorkspaceApplyContext,
  ApplyWorkspaceCommandResult
> = {
  async prepareContext(transaction, stored, _command, context) {
    return archiveContext(
      transaction,
      stored.record.state.archive,
      context.transactionTime,
      WORKSPACE_HOT_RETENTION.archiveMovesPerCommand,
    );
  },
  async persist(transaction, _stored, _command, _applied, context) {
    if (!(context.archive instanceof WorkspaceArchive)) {
      throw new HostContractError("INVALID_AGGREGATE_OUTPUT", "Workspace archive context is missing");
    }
    await context.archive.flush(transaction);
    return undefined;
  },
  reduceArchiveBatch(context) {
    const source = archiveContextSources.get(context);
    const budget = context.archiveMoveBudget ?? 0;
    if (source === undefined || budget === 0) return undefined;
    return archiveContext(
      source.transaction,
      source.anchor,
      context.transactionTime,
      Math.floor(budget / 2),
    );
  },
};
