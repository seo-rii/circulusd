import { describe, expect, it } from "vitest";

import {
  PROTOCOL_MAJOR,
  PROTOCOL_MINOR,
  PROTOCOL_NAME,
  encodeCanonicalCbor,
  type Digest,
} from "@circulusd/protocol-types";

import type { TransactionalStoragePort, TransactionPort } from "../src/host/contracts.ts";
import { WorkspaceCell, workspaceCellName } from "../src/host/index.ts";
import { WorkspaceArchive } from "../src/host/workspace-archive.ts";
import { HOST_RPC_CONTRACTS, type HostRpcOperation, type HostRpcResponse } from "../src/host/rpc.ts";
import {
  ChunkedAggregateStorage,
  MAX_RECORD_BYTES,
  MAX_RECORD_ITEMS,
} from "../src/host/storage.ts";
import {
  WORKSPACE_HOT_RETENTION,
  WORKSPACE_WRITE_QUEUE_LIMIT,
  applyWorkspaceCommand,
  assertWorkspaceInvariants,
  createWorkspaceState,
  lookupWorkspaceInvocation,
  migrateWorkspaceState,
  retainedWorkspaceObjectDigests,
  type WorkspaceAggregateState,
  type WorkspaceArchivedInvocation,
  type WorkspaceAuthoritySnapshot,
  type WorkspaceCommand,
  type WorkspaceCommandOutcome,
  type WorkspaceInvocationRecord,
  type WorkspaceLeaseFence,
  type WorkspaceWriteLease,
} from "../src/workspace/index.ts";

/**
 * Plain transactional storage: atomic commit of a staged write set without the
 * whole-store snapshot that RestartableDurableStorage takes per transaction, so
 * thousands of commands stay linear in the archive size.
 */
class MemoryDurableStorage implements TransactionalStoragePort {
  readonly values = new Map<string, unknown>();
  async transaction<Result>(callback: (transaction: TransactionPort) => Promise<Result>): Promise<Result> {
    const writes = new Map<string, unknown>();
    const deleted = Symbol("deleted");
    const transaction: TransactionPort = {
      get: async <Value>(key: string) => {
        const value = writes.has(key) ? writes.get(key) : this.values.get(key);
        return value === undefined || value === deleted
          ? undefined
          : structuredClone(value) as Value;
      },
      put: async <Value>(key: string, value: Value) => {
        writes.set(key, structuredClone(value));
      },
      delete: async (key: string) => {
        const existed = (writes.has(key) ? writes.get(key) : this.values.get(key)) !== undefined &&
          writes.get(key) !== deleted;
        writes.set(key, deleted);
        return existed;
      },
    };
    const result = await callback(transaction);
    for (const [key, value] of writes) {
      if (value === deleted) this.values.delete(key);
      else this.values.set(key, value);
    }
    return result;
  }
}

const hex = (value: number, width = 64) => value.toString(16).padStart(width, "0");
const rootDigest = (index: number): Digest => `sha256:${hex(index)}`;
const requestDigest = (invocation: string): Digest =>
  `sha256:${hex([...invocation].reduce((sum, character) => (sum * 31 + character.charCodeAt(0)) % 2 ** 40, 7), 64)}`;
const FAR = 10_000_000_000;

function authority(
  invocationId: string,
  overrides: Partial<WorkspaceAuthoritySnapshot> = {},
): WorkspaceAuthoritySnapshot {
  return {
    purpose: "admission",
    serviceBinding: "workspace",
    tenantId: "tenant-1",
    userId: "user-1",
    sessionId: "session-1",
    workspaceId: "workspace-1",
    turnId: "turn-1",
    runtimeRevision: "runtime-1",
    policySnapshotDigest: `sha256:${"a".repeat(64)}`,
    emergencyOverlayDigest: `sha256:${"b".repeat(64)}`,
    effectivePermissions: ["workspace.read", "workspace.write"],
    sessionStatus: "active",
    turnStatus: "active",
    turnLeaseActive: true,
    turnLeaseExpiresAt: FAR,
    effectStatus: "dispatched",
    effectService: "workspace",
    effectOperation: "workspace.commit",
    effectId: `effect-${invocationId}`,
    invocationId,
    requestDigest: requestDigest(invocationId),
    replayPolicy: "idempotency-key",
    dispatchAttempt: 1,
    turnLeaseGeneration: 1,
    placementGeneration: 1,
    sandboxGeneration: 1,
    sandboxId: "sandbox-1",
    backend: "nsjail",
    authorizationGeneration: 1,
    issuedAt: 0,
    expiresAt: FAR,
    ...overrides,
  };
}

function fence(lease: WorkspaceWriteLease): WorkspaceLeaseFence {
  return {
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
  };
}

function envelope(operation: HostRpcOperation, payload: unknown) {
  return {
    protocol: PROTOCOL_NAME,
    major: PROTOCOL_MAJOR,
    minor: PROTOCOL_MINOR,
    schemaDigest: HOST_RPC_CONTRACTS[operation].schemaDigest,
    requestId: "workspace-retention-request",
    payload,
  };
}

function result<Value>(response: HostRpcResponse<Value>): Value {
  if (!response.payload.ok) {
    throw Object.assign(new Error(response.payload.error.message), {
      code: response.payload.error.code,
    });
  }
  return response.payload.result;
}

type CommitCommand = Extract<WorkspaceCommand, { kind: "commit_workspace" }>;

async function workspaceHost() {
  let now = 1_000;
  const storage = new MemoryDurableStorage();
  const physicalId = (name: string) => ({
    toString: () => name,
    equals: (other: unknown) => String(other) === name,
  });
  const cellId = physicalId(workspaceCellName("tenant-1", "workspace-1"));
  const openCell = () => new WorkspaceCell(
    { storage, id: cellId } as never,
    { WORKSPACE_CELL: { idFromName: physicalId } } as never,
    () => now,
  );
  let cell = openCell();
  result(await cell.initializeWorkspace(envelope("workspace.initialize", {
    workspaceId: "workspace-1",
    tenantId: "tenant-1",
    initialRootDigest: rootDigest(0),
  })));
  const records = new ChunkedAggregateStorage<WorkspaceAggregateState>(
    "workspace",
    assertWorkspaceInvariants,
    { currentId: cellId, namespace: { idFromName: physicalId } },
    migrateWorkspaceState,
  );
  let sequence = 0;
  const execute = async (command: Omit<WorkspaceCommand, "expectedEventSequence" | "now"> & {
    readonly expectedEventSequence?: number;
  }): Promise<{ outcome: WorkspaceCommandOutcome; replayed: boolean }> => {
    now += 1;
    const committed = result(await cell.executeWorkspaceCommand(envelope("workspace.execute", {
      expectedEventSequence: sequence,
      now,
      ...command,
    })));
    sequence = committed.version;
    return committed;
  };
  let revision = 0;
  // `closure` objects form the root closure: the root and closure - 1 others.
  const commitCommand = (
    lease: WorkspaceWriteLease,
    ticketId: string,
    index: number,
    closure = 1,
  ): CommitCommand => {
    const objects = Array.from({ length: closure }, (_, object) => rootDigest(index + object * 1_000_000));
    return {
      kind: "commit_workspace",
      expectedEventSequence: sequence,
      now,
      materializationTicketId: ticketId,
      leaseFence: fence(lease),
      baseRevision: revision,
      workspaceCommitId: `commit-${index}`,
      postExecutionRootDigest: rootDigest(index),
      referencedObjectDigests: objects,
      protectionProofs: objects.map((objectDigest, object) => ({
        permitId: closure === 1 ? `permit-${index}` : `permit-${index}-${hex(object, 6)}`,
        tenantId: "tenant-1",
        objectDigest,
        guardGeneration: 1,
        status: "protected",
      })),
      authority: { ...lease.admissionAuthority, purpose: "settlement" },
    };
  };
  const acquireCommand = (
    invocationId: string,
    leaseId: string,
    options: {
      readonly overrides?: Partial<WorkspaceAuthoritySnapshot>;
      readonly projectionGeneration?: number;
      readonly waitPolicy?: "queue" | "fail";
    } = {},
  ) => {
    const admission = authority(invocationId, options.overrides);
    return {
      kind: "acquire_write_lease",
      authority: admission,
      requestedLeaseId: leaseId,
      sandboxId: admission.sandboxId,
      backend: admission.backend,
      projectionGeneration: options.projectionGeneration ?? 1,
      requestedLeaseTtlMs: 60_000,
      requestedMaximumHoldMs: 120_000,
      acquireDeadline: FAR,
      waitPolicy: options.waitPolicy ?? "queue",
    } as WorkspaceCommand;
  };
  const acquire = async (
    invocationId: string,
    leaseId: string,
    options: Parameters<typeof acquireCommand>[2] = {},
  ) => {
    const acquired = await execute(acquireCommand(invocationId, leaseId, options));
    if (acquired.outcome.kind !== "write_lease_acquired") throw new Error("expected a lease");
    return acquired.outcome.lease;
  };
  const writeCommand = (lease: WorkspaceWriteLease, ticketId: string, ticketTtlMs = 60_000) => ({
    kind: "prepare_materialization",
    ticketId,
    accessMode: "read_write",
    requestedRevision: revision,
    authority: lease.admissionAuthority,
    sandboxId: lease.sandboxId,
    backend: lease.backend,
    projectionGeneration: lease.projectionGeneration,
    leaseFence: fence(lease),
    ticketTtlMs,
  } as WorkspaceCommand);
  const prepareWrite = (lease: WorkspaceWriteLease, ticketId: string, ticketTtlMs = 60_000) =>
    execute(writeCommand(lease, ticketId, ticketTtlMs));
  const commitLease = async (
    lease: WorkspaceWriteLease,
    ticketId: string,
    index: number,
    closure = 1,
  ) => {
    const command = commitCommand(lease, ticketId, index, closure);
    const committed = await execute(command);
    revision += 1;
    return { command, committed };
  };
  const commitCycle = async (index: number, closure = 1) => {
    const lease = await acquire(`invocation-${index}`, `lease-${index}`);
    await prepareWrite(lease, `ticket-${index}`);
    return { ...await commitLease(lease, `ticket-${index}`, index, closure), lease };
  };
  const readOnlyCommand = (index: number, ticketTtlMs = 1, requestedRevision = revision) => ({
    kind: "prepare_materialization",
    ticketId: `read-ticket-${index}`,
    accessMode: "read_only",
    requestedRevision,
    authority: authority(`reader-${index}`, { effectivePermissions: ["workspace.read"] }),
    sandboxId: "sandbox-1",
    backend: "nsjail",
    projectionGeneration: 1,
    leaseFence: null,
    ticketTtlMs,
  } as WorkspaceCommand);
  const readOnlyCycle = (index: number, ticketTtlMs = 1) =>
    execute(readOnlyCommand(index, ticketTtlMs));
  return {
    get cell() { return cell; },
    restart() { cell = openCell(); },
    storage,
    execute,
    acquireCommand,
    acquire,
    prepareWrite,
    writeCommand,
    commitLease,
    commitCycle,
    readOnlyCommand,
    readOnlyCycle,
    release: (lease: WorkspaceWriteLease) => execute({
      kind: "release_write_lease",
      leaseFence: fence(lease),
      authority: lease.admissionAuthority,
    } as WorkspaceCommand),
    advance(milliseconds: number) { now += milliseconds; },
    get sequence() { return sequence; },
    get revision() { return revision; },
    async replay(command: CommitCommand) {
      now += 1;
      return result(await cell.executeWorkspaceCommand(envelope("workspace.execute", command)));
    },
    async lookup(invocationId: string): Promise<WorkspaceInvocationRecord | null> {
      return result(await cell.lookupWorkspaceInvocation(envelope("workspace.lookup-invocation", {
        invocationId,
        requestDigest: requestDigest(invocationId),
        authority: { ...authority(invocationId), purpose: "settlement" },
        now,
      })));
    },
    /** Replaces the stored state as a legacy deployment would have left it. */
    async overwriteStoredState(state: unknown) {
      const lenient = new ChunkedAggregateStorage<unknown>(
        "workspace",
        () => undefined,
        { currentId: cellId, namespace: { idFromName: physicalId } },
      );
      await storage.transaction(async (transaction) => {
        const stored = await lenient.read(transaction);
        if (stored === undefined) throw new Error("expected stored Workspace");
        await lenient.write(transaction, { ...stored.record, state }, stored.manifest);
      });
      const adopted = state as WorkspaceAggregateState;
      sequence = adopted.eventSequence;
      revision = adopted.revision;
    },
    async readState(): Promise<WorkspaceAggregateState> {
      return storage.transaction(async (transaction) => {
        const stored = await records.read(transaction);
        if (stored === undefined) throw new Error("expected stored Workspace");
        return stored.record.state;
      });
    },
  };
}

function assertWithinHostRecordLimits(state: WorkspaceAggregateState): number {
  const encoded = encodeCanonicalCbor(
    {
      formatVersion: 2,
      aggregateKind: "workspace",
      initializationDigest: rootDigest(0),
      cellName: "cell",
      physicalCellId: "cell",
      state,
    },
    { maxBytes: MAX_RECORD_BYTES, maxItems: MAX_RECORD_ITEMS, maxDepth: 72 },
  );
  return encoded.byteLength;
}


const expectCode = async (promise: Promise<unknown>, code: string) =>
  expect(promise).rejects.toMatchObject({ code });

describe("Workspace hot-state retention", () => {
  it("keeps committing after thousands of commits within the host record limits", async () => {
    const host = await workspaceHost();
    const sizes: number[] = [];
    for (let index = 1; index <= 1_200; index += 1) {
      await host.commitCycle(index);
      if (index % 200 === 0) sizes.push(assertWithinHostRecordLimits(await host.readState()));
    }
    const state = await host.readState();
    expect(state.revision).toBe(1_200);
    // The hot record is flat once the windows are full; the rest is archived.
    expect(state.revisions).toHaveLength(WORKSPACE_HOT_RETENTION.revisions);
    expect(state.invocationLedger).toHaveLength(WORKSPACE_HOT_RETENTION.revisions);
    expect(state.leaseHistory.length).toBeLessThanOrEqual(WORKSPACE_HOT_RETENTION.revisions);
    expect(state.knownLeaseIds.length).toBeLessThanOrEqual(WORKSPACE_HOT_RETENTION.knownLeaseIds);
    expect(state.knownMaterializationTicketIds.length)
      .toBeLessThanOrEqual(WORKSPACE_HOT_RETENTION.knownMaterializationTicketIds);
    expect(state.archive.size).toBeGreaterThan(2_000);
    expect(Math.max(...sizes)).toBeLessThan(MAX_RECORD_BYTES / 16);
    expect(sizes.at(-1)!).toBeLessThanOrEqual(sizes[0]! * 1.02);
  }, 600_000);

  it("keeps committing large root closures by shrinking the hot window to fit", async () => {
    const host = await workspaceHost();
    // 450 objects cost about 6,750 items per revision: sixteen of them exceed
    // the host record, so a count-only window stopped every commit at the 15th.
    const commits: { command: CommitCommand; committed: { outcome: WorkspaceCommandOutcome } }[] = [];
    for (let index = 1; index <= 16; index += 1) {
      commits.push(await host.commitCycle(index, 450));
      assertWithinHostRecordLimits(await host.readState());
    }
    const state = await host.readState();
    expect(state.revision).toBe(16);
    expect(state.revisions.at(-1)?.revision).toBe(16);
    expect(state.revisions.length).toBeGreaterThanOrEqual(2);
    expect(state.revisions.length).toBeLessThan(WORKSPACE_HOT_RETENTION.revisions);
    expect(state.invocationLedger).toHaveLength(state.revisions.length);
    // A revision archived for size still answers replay and lookup.
    const first = commits[0]!;
    expect(state.revisions[0]!.revision).toBeGreaterThan(1);
    const replayed = await host.replay(first.command);
    expect(replayed.replayed).toBe(true);
    expect(replayed.outcome).toEqual(first.committed.outcome);
    expect((await host.lookup("invocation-1"))?.result.revision).toBe(1);
    // Small commits afterwards fill the count window again.
    for (let index = 17; index <= 32; index += 1) await host.commitCycle(index);
    expect((await host.readState()).revisions).toHaveLength(WORKSPACE_HOT_RETENTION.revisions);
  }, 600_000);

  it("keeps writing large closures while an old read snapshot stays pinned across restarts", async () => {
    const host = await workspaceHost();
    const first = await host.commitCycle(1, 450);
    const read = host.readOnlyCommand(1, 1_000, 1);
    const issued = await host.execute(read);
    for (let index = 2; index <= 16; index += 1) {
      await host.commitCycle(index, 450);
      if (index === 10) host.restart();
    }
    const state = await host.readState();
    assertWithinHostRecordLimits(state);
    expect(state.revision).toBe(16);
    expect(state.revisions[0]!.revision).toBeGreaterThan(2);
    expect(state.pinnedSnapshots).toEqual([{ revision: 1, rootDigest: rootDigest(1), invocationId: "invocation-1" }]);
    expect(state.invocationLedger.some((entry) => entry.invocationId === "invocation-1")).toBe(false);
    host.restart();
    expect(await host.execute(read)).toMatchObject({ outcome: issued.outcome, replayed: true });
    expect((await host.replay(first.command)).outcome).toEqual(first.committed.outcome);
    expect((await host.lookup("invocation-1"))?.referencedObjectDigests).toHaveLength(450);
    await expectCode(host.execute(host.readOnlyCommand(2, FAR, 2)), "FAILED_PRECONDITION");
    await host.execute(host.readOnlyCommand(3, 2_000, 1));
    host.advance(1_000);
    await host.execute({ kind: "reconcile_write_queue" });
    expect((await host.readState()).pinnedSnapshots).toEqual(state.pinnedSnapshots);
    host.advance(1_000);
    await expectCode(host.execute(host.readOnlyCommand(4, FAR, 1)), "FAILED_PRECONDITION");
    await host.execute({ kind: "reconcile_write_queue" });
    expect((await host.readState()).pinnedSnapshots).toEqual([]);
    await expectCode(host.execute(read), "ALREADY_EXISTS");
    expect((await host.lookup("invocation-1"))?.result.revision).toBe(1);
  }, 600_000);

  it("marks both genesis and archived closures, and rejects incomplete or inconsistent pins", async () => {
    const host = await workspaceHost();
    await host.execute(host.readOnlyCommand(0, FAR, 0));
    await host.commitCycle(1, 2);
    await host.execute(host.readOnlyCommand(1, FAR, 1));
    for (let index = 2; index <= 18; index += 1) await host.commitCycle(index);
    const state = await host.readState();
    expect(state.pinnedSnapshots.map((pin) => pin.revision)).toEqual([0, 1]);
    const marks = (snapshot: WorkspaceAggregateState) => host.storage.transaction((transaction) =>
      retainedWorkspaceObjectDigests(snapshot, new WorkspaceArchive(transaction, state.archive)));
    const retained = await marks(state);
    expect(retained.has(rootDigest(0))).toBe(true);
    expect(retained.has(rootDigest(1))).toBe(true);
    expect(retained.has(rootDigest(1_000_001))).toBe(true);
    expect(retained.has(rootDigest(2))).toBe(false);
    expect(retained.has(rootDigest(18))).toBe(true);
    expect(await host.execute(host.readOnlyCommand(0, FAR, 0))).toMatchObject({ replayed: true });
    const pin = state.pinnedSnapshots[1]!;
    // A valid index entry alone does not prove all objects are protected.
    class IncompleteArchive extends WorkspaceArchive {
      override async get(key: string) {
        const entry = await super.get(key);
        if (entry?.kind !== "row") return entry;
        const row = entry.value as WorkspaceArchivedInvocation;
        return { ...entry, value: { ...row, ledger: { ...row.ledger, protectionProofs: [] } } };
      }
    }
    await expectCode(host.storage.transaction((transaction) =>
      retainedWorkspaceObjectDigests(state, new IncompleteArchive(transaction, state.archive))), "FAILED_PRECONDITION");
    for (const invocationId of ["invocation-2", "missing"]) {
      const inconsistent = structuredClone(state);
      inconsistent.pinnedSnapshots[1] = { ...pin, invocationId };
      await expectCode(marks(inconsistent), "FAILED_PRECONDITION");
    }
    for (const invalid of [
      { ...state, pinnedSnapshots: [] },
      { ...state, pinnedSnapshots: [...state.pinnedSnapshots, { ...pin }] },
      { ...state, materializationTickets: [] },
      { ...state, pinnedSnapshots: [state.pinnedSnapshots[0]!, { ...pin, rootDigest: rootDigest(2) }] },
    ]) {
      expect(() => assertWorkspaceInvariants(invalid))
        .toThrowError(expect.objectContaining({ code: "FAILED_PRECONDITION" }));
    }
  }, 120_000);

  it("migrates a schema-4 archive without losing the old anchor or the active reader", async () => {
    const host = await workspaceHost();
    for (let index = 1; index <= 17; index += 1) await host.commitCycle(index);
    const reader = host.readOnlyCommand(1, FAR, 2);
    await host.execute(reader);
    const before = await host.readState();
    expect(before.archive.size).toBeGreaterThan(0);
    const legacy = { ...before, schemaVersion: 4 } as Record<string, unknown>;
    expect(() => migrateWorkspaceState(legacy)).toThrowError(expect.objectContaining({ code: "FAILED_PRECONDITION" }));
    Reflect.deleteProperty(legacy, "pinnedSnapshots");
    await host.overwriteStoredState(legacy);
    host.restart();
    expect(await host.readState()).toEqual(before);
    await host.commitCycle(18);
    expect((await host.readState()).pinnedSnapshots.map((pin) => pin.revision)).toEqual([2]);
    expect(await host.execute(reader)).toMatchObject({ replayed: true });
    expect((await host.lookup("invocation-1"))?.result.revision).toBe(1);
  }, 120_000);

  it("refuses a root closure that one revision cannot hold and stays usable", async () => {
    const host = await workspaceHost();
    await host.commitCycle(1);
    const lease = await host.acquire("invocation-2", "lease-2");
    await host.prepareWrite(lease, "ticket-2");
    const before = await host.readState();
    await expectCode(host.commitLease(lease, "ticket-2", 2, 2_000), "RESOURCE_EXHAUSTED");
    expect(await host.readState()).toEqual(before);
    // The lease and its ticket are intact: the same invocation commits less.
    const { committed } = await host.commitLease(lease, "ticket-2", 2, 100);
    expect(committed.outcome.kind).toBe("workspace_committed");
    assertWithinHostRecordLimits(await host.readState());
  }, 120_000);


  it("judges a lookup authority at the cell clock, not at the query's now", async () => {
    const host = await workspaceHost();
    await host.commitCycle(1);
    // The cell clock is past 1,000. This settlement authority and its turn
    // lease ended at 500; a caller-chosen now of 100 used to make it valid.
    const lookup = (now: number) => host.cell.lookupWorkspaceInvocation(envelope(
      "workspace.lookup-invocation",
      {
        invocationId: "invocation-1",
        requestDigest: requestDigest("invocation-1"),
        authority: {
          ...authority("invocation-1"),
          purpose: "settlement",
          turnLeaseExpiresAt: 500,
          expiresAt: 500,
        },
        now,
      },
    ));
    for (const now of [100, 2_000]) {
      expect((await lookup(now)).payload).toMatchObject({
        ok: false,
        error: { code: "FAILED_PRECONDITION" },
      });
    }
    expect((await host.lookup("invocation-1"))?.result.revision).toBe(1);
  });

  it("keeps preparing read-only materializations after thousands of tickets", async () => {
    const host = await workspaceHost();
    for (let index = 1; index <= 2_000; index += 1) {
      await host.readOnlyCycle(index);
      host.advance(5);
    }
    const state = await host.readState();
    assertWithinHostRecordLimits(state);
    // Expired read-only tickets are pruned at trusted time on the next command.
    expect(state.materializationTickets.length).toBeLessThanOrEqual(1);
    // Unreferenced IDs beyond the window are archived; live tickets keep theirs hot.
    expect(state.knownMaterializationTicketIds.length)
      .toBeLessThanOrEqual(
        WORKSPACE_HOT_RETENTION.knownMaterializationTicketIds + state.materializationTickets.length,
      );
    // An expired, pruned and archived ticket ID stays consumed.
    await expectCode(host.execute(host.readOnlyCommand(1, 60_000)), "ALREADY_EXISTS");
    expect((await host.readOnlyCycle(2_001, 60_000)).outcome.kind).toBe("materialization_prepared");
  }, 600_000);

  it("replays committed invocations inside and beyond the hot window", async () => {
    const host = await workspaceHost();
    const first = await host.commitCycle(1);
    let last = first;
    for (let index = 2; index <= 80; index += 1) {
      last = await host.commitCycle(index);
    }
    const state = await host.readState();
    expect(state.invocationLedger.some((record) => record.invocationId === "invocation-1")).toBe(false);
    expect(state.invocationLedger.some((record) => record.invocationId === "invocation-80")).toBe(true);
    const version = host.sequence;

    // Inside the window: the hot ledger answers.
    expect(await host.replay(last.command)).toEqual({ ...last.committed, version, replayed: true });
    // Beyond the window: the archived ledger answers with the same receipt.
    expect(await host.replay(first.command)).toEqual({ ...first.committed, version, replayed: true });
    await expectCode(
      host.replay({ ...first.command, workspaceCommitId: "commit-other" }),
      "IDEMPOTENCY_CONFLICT",
    );
    await expectCode(
      host.replay({
        ...first.command,
        authority: { ...first.command.authority, effectId: "another-effect" },
      }),
      "STALE_GENERATION",
    );
    expect(await host.readState()).toEqual(state);

    expect(await host.lookup("invocation-1")).toMatchObject({
      invocationId: "invocation-1",
      status: "committed",
      result: { workspaceCommitId: "commit-1", revision: 1 },
      // GC protection permits recorded with the commit survive archiving.
      pendingProtectionPermitIds: ["permit-1"],
    });
    expect(await host.lookup("invocation-never-seen")).toBeNull();

    // A committed invocation is never admitted again, even once archived.
    await expectCode(
      host.execute(host.acquireCommand("invocation-1", "lease-fresh", {
        overrides: { dispatchAttempt: 2 },
        projectionGeneration: 2,
      })),
      "ALREADY_EXISTS",
    );
    // No read-only ticket pins this archived revision.
    await expectCode(host.execute(host.readOnlyCommand(9_000, 60_000, 1)), "FAILED_PRECONDITION");
  }, 120_000);

  it("keeps rejecting reuse of archived lease, ticket and commit IDs", async () => {
    const host = await workspaceHost();
    for (let index = 1; index <= 120; index += 1) {
      await host.commitCycle(index);
    }
    const state = await host.readState();
    expect(state.knownLeaseIds).not.toContain("lease-1");
    expect(state.knownMaterializationTicketIds).not.toContain("ticket-1");
    expect(state.revisions.some((revision) => revision.workspaceCommitId === "commit-1")).toBe(false);

    await expectCode(host.execute(host.acquireCommand("invocation-new", "lease-1")), "ALREADY_EXISTS");
    const lease = await host.acquire("invocation-new", "lease-new");
    await expectCode(host.prepareWrite(lease, "ticket-1"), "ALREADY_EXISTS");
    await host.prepareWrite(lease, "ticket-new");
    await expectCode(
      host.execute({
        kind: "commit_workspace",
        materializationTicketId: "ticket-new",
        leaseFence: fence(lease),
        baseRevision: host.revision,
        workspaceCommitId: "commit-1",
        postExecutionRootDigest: rootDigest(50_000),
        referencedObjectDigests: [rootDigest(50_000)],
        protectionProofs: [{
          permitId: "permit-new",
          tenantId: "tenant-1",
          objectDigest: rootDigest(50_000),
          guardGeneration: 1,
          status: "protected",
        }],
        authority: { ...lease.admissionAuthority, purpose: "settlement" },
      } as WorkspaceCommand),
      "ALREADY_EXISTS",
    );
    await host.commitLease(lease, "ticket-new", 50_000);
  }, 120_000);

  it("keeps the active lease, queued waiters and pinned snapshots usable during compaction", async () => {
    const host = await workspaceHost();
    await host.commitCycle(1);
    // A long-lived read-only ticket pins revision 1 (within pinnedRevisions).
    await host.execute(host.readOnlyCommand(1, FAR));
    for (let index = 2; index < WORKSPACE_HOT_RETENTION.pinnedRevisions; index += 1) {
      await host.commitCycle(index);
    }
    let state = await host.readState();
    expect(state.pinnedSnapshots.map((pin) => pin.revision)).toEqual([1]);
    expect(state.revisions).toHaveLength(WORKSPACE_HOT_RETENTION.revisions);
    expect(state.invocationLedger.some((record) => record.invocationId === "invocation-1")).toBe(false);
    expect((await host.lookup("invocation-1"))?.result.revision).toBe(1);
    // The pinned ticket still replays.
    expect(await host.execute({ ...host.readOnlyCommand(1, FAR), requestedRevision: 1 } as WorkspaceCommand))
      .toMatchObject({ replayed: true });

    // An active holder and a queued waiter survive heavy archiving churn from
    // fail-policy conflict receipts of many other invocations.
    const holder = await host.acquire("holder", "lease-holder");
    const waiter = await host.execute(host.acquireCommand("waiter", "lease-waiter"));
    expect(waiter.outcome.kind).toBe("write_lease_queued");
    for (let index = 1; index <= 100; index += 1) {
      const conflict = await host.execute(
        host.acquireCommand(`contender-${index}`, `lease-contender-${index}`, { waitPolicy: "fail" }),
      );
      expect(conflict.outcome.kind).toBe("write_lease_conflict");
    }
    state = await host.readState();
    expect(state.leaseConflicts.length).toBeLessThanOrEqual(WORKSPACE_HOT_RETENTION.terminalInvocations);
    expect(state.activeWriteLease?.invocationId).toBe("holder");
    expect(state.writeQueue.map((entry) => entry.authority.invocationId)).toEqual(["waiter"]);
    expect(state.knownLeaseIds).toEqual(expect.arrayContaining(["lease-holder", "lease-waiter"]));

    // An archived conflict receipt still replays exactly.
    expect(await host.execute(
      host.acquireCommand("contender-1", "lease-contender-1", { waitPolicy: "fail" }),
    )).toMatchObject({ replayed: true, outcome: { kind: "write_lease_conflict" } });

    await host.prepareWrite(holder, "ticket-holder");
    await host.commitLease(holder, "ticket-holder", 70_000);
    const promoted = await host.execute(host.acquireCommand("waiter", "lease-waiter"));
    expect(promoted.outcome.kind).toBe("write_lease_acquired");
  }, 120_000);

  it("revokes a reader's pin on a revision outside the pinned window", async () => {
    const host = await workspaceHost();
    await host.commitCycle(1);
    // The reader pins revision 1 for as long as its turn lease lives.
    await host.execute(host.readOnlyCommand(1, FAR, 1));
    let index = 2;
    for (; index <= WORKSPACE_HOT_RETENTION.pinnedRevisions; index += 1) {
      await host.commitCycle(index);
    }
    let state = await host.readState();
    expect(state.pinnedSnapshots.map((pin) => pin.revision)).toEqual([1]);
    expect(state.materializationTickets.map((ticket) => ticket.ticketId)).toEqual(["read-ticket-1"]);

    // The next commit revokes the ticket and releases the detached pin.
    await host.commitCycle(index);
    state = await host.readState();
    expect(state.materializationTickets).toEqual([]);
    expect(state.pinnedSnapshots).toEqual([]);
    expect(state.revisions[0]!.revision).toBeGreaterThan(1);
    for (index += 1; index <= 40; index += 1) {
      await host.commitCycle(index);
    }
    state = await host.readState();
    expect(state.revisions).toHaveLength(WORKSPACE_HOT_RETENTION.revisions);
    // A revoked ticket does not replay, and its revision cannot be pinned again.
    await expectCode(host.execute(host.readOnlyCommand(1, FAR, 1)), "ALREADY_EXISTS");
    await expectCode(host.execute(host.readOnlyCommand(2, FAR, 1)), "FAILED_PRECONDITION");
  }, 120_000);

  it("does not let a reader that re-pins an old revision grow the hot window", async () => {
    const host = await workspaceHost();
    let refused = 0;
    for (let index = 1; index <= 100; index += 1) {
      await host.commitCycle(index);
      // The reader keeps asking for a fresh ticket on revision 1.
      try {
        await host.execute(host.readOnlyCommand(index, 50, 1));
      } catch (error) {
        expect(error).toMatchObject({ code: "FAILED_PRECONDITION" });
        refused += 1;
      }
    }
    const state = await host.readState();
    assertWithinHostRecordLimits(state);
    expect(refused).toBeGreaterThan(0);
    expect(state.revisions).toHaveLength(WORKSPACE_HOT_RETENTION.revisions);
    expect(state.materializationTickets).toEqual([]);
  }, 120_000);

  it("caps live read-only tickets and keeps writers committing", async () => {
    const host = await workspaceHost();
    await host.commitCycle(1);
    for (let index = 1; index <= WORKSPACE_HOT_RETENTION.liveReadOnlyTickets; index += 1) {
      await host.execute(host.readOnlyCommand(index, 1_000));
    }
    const full = await host.readState();
    await expectCode(
      host.execute(host.readOnlyCommand(WORKSPACE_HOT_RETENTION.liveReadOnlyTickets + 1, 1_000)),
      "RESOURCE_EXHAUSTED",
    );
    expect(await host.readState()).toEqual(full);
    // A writer is not affected by the readers.
    await host.commitCycle(2);
    // Once the tickets expire, readers are admitted again.
    host.advance(1_000);
    expect((await host.readOnlyCycle(WORKSPACE_HOT_RETENTION.liveReadOnlyTickets + 1, 1_000)).outcome.kind)
      .toBe("materialization_prepared");
  }, 120_000);


  it("caps live write tickets independently and settles an archived ticket after restart", async () => {
    const host = await workspaceHost();
    const lease = await host.acquire("holder", "lease-holder");
    const first = await host.prepareWrite(lease, "write-0", 1_000);
    for (let index = 1; index < 32; index += 1) await host.prepareWrite(lease, `write-${index}`, 1_000);
    await host.readOnlyCycle(1, 60_000);
    const full = await host.readState();
    expect(full.materializationTickets).toHaveLength(33);
    const replay = await host.prepareWrite(lease, "write-0", 1_000);
    expect(replay.outcome).toEqual(first.outcome);
    expect(replay.replayed).toBe(true);
    await expectCode(host.prepareWrite(lease, "write-0", 2_000), "IDEMPOTENCY_CONFLICT");
    await expectCode(host.prepareWrite(lease, "new", 1_000), "RESOURCE_EXHAUSTED");
    expect(await host.readState()).toEqual(full);
    host.advance(1_000);
    await expectCode(host.prepareWrite(lease, "write-0", 1_000), "LEASE_EXPIRED");
    await host.execute({ kind: "reconcile_write_queue" } as WorkspaceCommand);
    host.restart();
    const compact = await host.readState();
    expect(compact.materializationTickets.map(({ ticketId }) => ticketId)).toEqual(["read-ticket-1"]);
    expect(compact.archive.size - full.archive.size).toBeLessThanOrEqual(WORKSPACE_HOT_RETENTION.archiveMovesPerCommand);
    expect(compact.pendingWriteSettlements?.ticketIds.length).toBeGreaterThan(0);
    await host.execute({ kind: "reconcile_write_queue" } as WorkspaceCommand);
    expect((await host.readState()).pendingWriteSettlements).toBeUndefined();
    await expectCode(host.prepareWrite(lease, "write-0", 1_000), "ALREADY_EXISTS");
    await host.prepareWrite(lease, "new", 1_000);
    host.restart();
    const { command, committed } = await host.commitLease(lease, "write-0", 1);
    expect((await host.replay(command)).outcome).toEqual(committed.outcome);
    expect((await host.readState()).materializationTickets.map(({ ticketId }) => ticketId)).toEqual(["read-ticket-1"]);
  }, 120_000);

  it("never carries a retired write ticket into the next lease generation", async () => {
    const host = await workspaceHost();
    const first = await host.acquire("first", "lease-first");
    await host.prepareWrite(first, "retired", 1);
    await host.execute({ kind: "reconcile_write_queue" } as WorkspaceCommand);
    host.restart();
    expect((await host.readState()).materializationTickets).toEqual([]);
    await host.release(first);
    const next = await host.acquire("first", "lease-second", {
      overrides: { dispatchAttempt: 2 },
      projectionGeneration: 2,
    });
    expect(next.leaseGeneration).toBeGreaterThan(first.leaseGeneration);
    await expectCode(host.prepareWrite(next, "retired"), "ALREADY_EXISTS");
    await expectCode(host.commitLease(next, "retired", 1), "NOT_FOUND");
    await host.prepareWrite(next, "fresh");
    await host.commitLease(next, "fresh", 1);
  });

  it("bounds write settlement IDs even when the archive has no insertion budget", async () => {
    const host = await workspaceHost();
    const lease = await host.acquire("no-budget", "lease-no-budget");
    let state = await host.readState();
    for (let index = 0; index < 64; index += 1) {
      const command = { ...host.writeCommand(lease, `temporary-${index}`, 1), now: 2_000 + index,
        expectedEventSequence: state.eventSequence };
      state = (await applyWorkspaceCommand(state, command)).state;
    }
    expect(state.materializationTickets).toHaveLength(1);
    expect(state.pendingWriteSettlements?.ticketIds).toHaveLength(63);
    const stale = structuredClone(state);
    stale.pendingWriteSettlements!.leaseGeneration += 1;
    expect(() => assertWorkspaceInvariants(stale)).toThrow();
    await expectCode(applyWorkspaceCommand(state, { ...host.writeCommand(lease, "overflow", 1),
      expectedEventSequence: state.eventSequence, now: 2_064 }), "RESOURCE_EXHAUSTED");
  });

  it("drains over-limit legacy write tickets without losing settlement behind the archive budget", async () => {
    const host = await workspaceHost();
    const lease = await host.acquire("legacy", "lease-legacy");
    await host.prepareWrite(lease, "legacy-0", 100);
    const legacy = await host.readState();
    for (let index = 1; index < 35; index += 1) {
      const ticketId = `legacy-${index}`;
      legacy.materializationTickets.push({ ...structuredClone(legacy.materializationTickets[0]!), ticketId });
      legacy.knownMaterializationTicketIds.push(ticketId);
    }
    await host.overwriteStoredState(legacy);
    host.restart();
    expect((await host.prepareWrite(lease, "legacy-0", 100)).replayed).toBe(true);
    await expectCode(host.prepareWrite(lease, "more"), "RESOURCE_EXHAUSTED");
    host.advance(100);
    await host.prepareWrite(lease, "after-expiry");
    host.restart();
    const state = await host.readState();
    expect(state.materializationTickets.map(({ ticketId }) => ticketId)).toEqual(["after-expiry"]);
    expect(state.archive.size).toBeLessThanOrEqual(WORKSPACE_HOT_RETENTION.archiveMovesPerCommand);
    await host.commitLease(lease, "legacy-34", 1);
  });

  it("persists a queued writer's longer turn lease without moving its FIFO slot", async () => {
    const host = await workspaceHost();
    const holder = await host.acquire("holder", "lease-holder");
    const wait = (turnLeaseExpiresAt: number) => host.acquireCommand("A", "lease-A", {
      overrides: { turnLeaseExpiresAt, expiresAt: turnLeaseExpiresAt },
    });
    const first = await host.execute(wait(2_000));
    const queued = await host.readState();
    const stale = { ...wait(4_000), expectedEventSequence: host.sequence - 1 };
    await expectCode(host.execute(stale), "CONFLICT");
    await expectCode(host.execute({ ...wait(4_000), acquireDeadline: FAR - 1 } as WorkspaceCommand), "IDEMPOTENCY_CONFLICT");
    await expectCode(host.execute(host.acquireCommand("A", "lease-A", {
      overrides: { turnLeaseExpiresAt: 4_000, turnLeaseGeneration: 2 },
    })), "STALE_GENERATION");
    await expectCode(host.execute(wait(1_000)), "FAILED_PRECONDITION");
    expect(await host.readState()).toEqual(queued);
    const refreshed = await host.execute(wait(4_000));
    expect(refreshed.outcome).toEqual(first.outcome);
    expect(refreshed.replayed).toBe(false);
    expect(host.sequence).toBe(queued.eventSequence + 1);
    host.restart();
    const durable = await host.readState();
    expect(durable.writeQueue[0]?.authority.turnLeaseExpiresAt).toBe(4_000);
    expect(durable.nextLeaseEnqueueSequence).toBe(queued.nextLeaseEnqueueSequence);
    expect((await host.execute(stale)).replayed).toBe(true);
    expect((await host.execute(wait(2_000))).replayed).toBe(true);
    expect(await host.readState()).toEqual(durable);
    host.advance(1_000);
    expect((await host.execute(host.acquireCommand("B", "lease-B"))).outcome)
      .toMatchObject({ kind: "write_lease_queued", queuePosition: 2 });
    await host.release(holder);
    expect((await host.execute(wait(4_000))).outcome)
      .toMatchObject({ kind: "write_lease_acquired", lease: { invocationId: "A", expiresAt: 4_000 } });
  });

  it("does not promote a refreshed queued writer with a shorter turn lease", async () => {
    const host = await workspaceHost();
    const holder = await host.acquire("holder", "lease-holder");
    const wait = (turnLeaseExpiresAt: number) => host.acquireCommand("A", "lease-A", {
      overrides: { turnLeaseExpiresAt, expiresAt: turnLeaseExpiresAt },
    });
    await host.execute(wait(2_000));
    await host.execute(wait(4_000));
    await host.execute(host.acquireCommand("B", "lease-B"));
    await host.release(holder);
    host.restart();
    const before = await host.readState();
    await expectCode(host.execute(wait(2_000)), "FAILED_PRECONDITION");
    expect(await host.readState()).toEqual(before);
    expect((await host.execute(wait(4_000))).outcome).toMatchObject({
      kind: "write_lease_acquired", lease: { invocationId: "A", expiresAt: 4_000 },
    });
    expect((await host.readState()).writeQueue.map((entry) => entry.authority.invocationId)).toEqual(["B"]);
  });

  it("refreshes a later waiter after release while the earlier waiter retains the head", async () => {
    const host = await workspaceHost();
    const holder = await host.acquire("holder", "lease-holder");
    await host.execute(host.acquireCommand("A", "lease-A"));
    const wait = (turnLeaseExpiresAt: number) => host.acquireCommand("B", "lease-B", { overrides: { turnLeaseExpiresAt } });
    const first = await host.execute(wait(2_000));
    await host.release(holder);
    const updated = await host.execute(wait(4_000));
    expect(updated.outcome).toEqual(first.outcome);
    expect(updated.replayed).toBe(false);
    host.restart();
    expect((await host.readState()).writeQueue.map(({ authority }) => authority.turnLeaseExpiresAt)).toEqual([FAR, 4_000]);
  });

  it("bounds the write queue and keeps the workspace usable when it is full", async () => {
    const host = await workspaceHost();
    const holder = await host.acquire("holder", "lease-holder");
    for (let index = 1; index <= WORKSPACE_WRITE_QUEUE_LIMIT; index += 1) {
      const queued = await host.execute(host.acquireCommand(`waiter-${index}`, `lease-waiter-${index}`));
      expect(queued.outcome.kind).toBe("write_lease_queued");
    }
    const full = await host.readState();
    expect(full.writeQueue).toHaveLength(WORKSPACE_WRITE_QUEUE_LIMIT);
    assertWithinHostRecordLimits(full);
    await expectCode(
      host.execute(host.acquireCommand("waiter-overflow", "lease-waiter-overflow")),
      "RESOURCE_EXHAUSTED",
    );
    expect(await host.readState()).toEqual(full);
    // A queued waiter still replays, and a fail-policy contender still gets its receipt.
    expect(await host.execute(host.acquireCommand("waiter-1", "lease-waiter-1")))
      .toMatchObject({ outcome: { kind: "write_lease_queued" } });
    expect((await host.execute(
      host.acquireCommand("contender", "lease-contender", { waitPolicy: "fail" }),
    )).outcome.kind).toBe("write_lease_conflict");

    // Once the head is promoted a slot is free again.
    await host.release(holder);
    expect((await host.execute(host.acquireCommand("waiter-1", "lease-waiter-1"))).outcome.kind)
      .toBe("write_lease_acquired");
    expect((await host.execute(host.acquireCommand("waiter-overflow", "lease-waiter-overflow")))
      .outcome.kind).toBe("write_lease_queued");
  }, 120_000);

  it("resumes an archived uncommitted invocation only with its next attempt", async () => {
    const host = await workspaceHost();
    const released = await host.acquire("resumable", "lease-resumable-1");
    await host.release(released);
    for (let index = 1; index <= 40; index += 1) {
      const filler = await host.acquire(`terminal-${index}`, `lease-terminal-${index}`);
      await host.release(filler);
    }
    const state = await host.readState();
    expect(state.leaseHistory.some((record) => record.invocationId === "resumable")).toBe(false);

    // The archived history still pins the attempt and projection sequence.
    await expectCode(
      host.execute(host.acquireCommand("resumable", "lease-resumable-2", { projectionGeneration: 2 })),
      "STALE_GENERATION",
    );
    await expectCode(
      host.execute(host.acquireCommand("resumable", "lease-resumable-2", {
        overrides: { dispatchAttempt: 2 },
      })),
      "STALE_GENERATION",
    );
    await expectCode(
      host.execute(host.acquireCommand("resumable", "lease-resumable-2", {
        overrides: { dispatchAttempt: 2, requestDigest: rootDigest(77) },
        projectionGeneration: 2,
      })),
      "IDEMPOTENCY_CONFLICT",
    );
    const resumed = await host.acquire("resumable", "lease-resumable-2", {
      overrides: { dispatchAttempt: 2 },
      projectionGeneration: 2,
    });
    expect(resumed).toMatchObject({ invocationId: "resumable", dispatchAttempt: 2 });
    expect((await host.readState()).leaseHistory.find((record) => record.invocationId === "resumable"))
      .toMatchObject({ status: "active", latestDispatchAttempt: 2 });
  }, 120_000);

  it("fails closed without the archive once records were archived", async () => {
    const host = await workspaceHost();
    for (let index = 1; index <= 40; index += 1) {
      await host.commitCycle(index);
    }
    const state = await host.readState();
    expect(state.archive.size).toBeGreaterThan(0);
    await expectCode(
      applyWorkspaceCommand(state, {
        ...host.acquireCommand("invocation-1", "lease-1"),
        expectedEventSequence: state.eventSequence,
        now: 10_000,
      } as WorkspaceCommand),
      "FAILED_PRECONDITION",
    );
    expect(() => lookupWorkspaceInvocation(
      state,
      "invocation-1",
      requestDigest("invocation-1"),
      { ...authority("invocation-1"), purpose: "settlement" },
      10_000,
    )).toThrowError(expect.objectContaining({ code: "FAILED_PRECONDITION" }));
  }, 120_000);

  it("migrates a stored schema-3 backlog and drains it within the per-command budget", async () => {
    // A schema-3 deployment kept every record hot. Build such a backlog with the
    // pure aggregate, which archives nothing without the cell archive.
    let state = createWorkspaceState({
      workspaceId: "workspace-1",
      tenantId: "tenant-1",
      initialRootDigest: rootDigest(0),
    });
    let now = 100;
    const apply = async (command: Record<string, unknown>) => {
      now += 1;
      const applied = await applyWorkspaceCommand(state, {
        expectedEventSequence: state.eventSequence,
        now,
        ...command,
      } as unknown as WorkspaceCommand);
      state = applied.state;
      return applied.outcome;
    };
    for (let index = 1; index <= 60; index += 1) {
      const admission = authority(`invocation-${index}`);
      const outcome = await apply({
        kind: "acquire_write_lease",
        authority: admission,
        requestedLeaseId: `lease-${index}`,
        sandboxId: admission.sandboxId,
        backend: admission.backend,
        projectionGeneration: 1,
        requestedLeaseTtlMs: 60_000,
        requestedMaximumHoldMs: 120_000,
        acquireDeadline: FAR,
        waitPolicy: "queue",
      });
      if (outcome.kind !== "write_lease_acquired") throw new Error("expected a lease");
      await apply({
        kind: "prepare_materialization",
        ticketId: `ticket-${index}`,
        accessMode: "read_write",
        requestedRevision: state.revision,
        authority: admission,
        sandboxId: admission.sandboxId,
        backend: admission.backend,
        projectionGeneration: 1,
        leaseFence: fence(outcome.lease),
        ticketTtlMs: 60_000,
      });
      await apply({
        kind: "commit_workspace",
        materializationTicketId: `ticket-${index}`,
        leaseFence: fence(outcome.lease),
        baseRevision: state.revision,
        workspaceCommitId: `commit-${index}`,
        postExecutionRootDigest: rootDigest(index),
        referencedObjectDigests: [rootDigest(index)],
        protectionProofs: [{
          permitId: `permit-${index}`,
          tenantId: "tenant-1",
          objectDigest: rootDigest(index),
          guardGeneration: 1,
          status: "protected",
        }],
        authority: { ...admission, purpose: "settlement" },
      });
    }
    expect(state.revisions).toHaveLength(61);
    const legacy = structuredClone(state) as unknown as Record<string, unknown>;
    legacy.schemaVersion = 3;
    Reflect.deleteProperty(legacy, "archive");
    Reflect.deleteProperty(legacy, "pinnedSnapshots");

    const host = await workspaceHost();
    await host.overwriteStoredState(legacy);
    const migrated = await host.readState();
    expect(migrated).toMatchObject({ schemaVersion: 5, pinnedSnapshots: [], archive: { size: 0 } });
    expect(migrated.revisions).toHaveLength(61);

    // Each command moves at most archiveMovesPerCommand records.
    await host.readOnlyCycle(1);
    const afterOne = await host.readState();
    expect(afterOne.revisions.length).toBe(
      // Genesis leaves for free; each committed revision costs two insertions.
      61 - 1 - WORKSPACE_HOT_RETENTION.archiveMovesPerCommand / 2,
    );
    for (let index = 61; index <= 64; index += 1) {
      await host.commitCycle(index);
    }
    const drained = await host.readState();
    expect(drained.revisions).toHaveLength(WORKSPACE_HOT_RETENTION.revisions);
    expect(drained.knownLeaseIds.length).toBeLessThanOrEqual(WORKSPACE_HOT_RETENTION.knownLeaseIds);
    expect(await host.lookup("invocation-1")).toMatchObject({
      result: { workspaceCommitId: "commit-1", revision: 1 },
    });
    await expectCode(host.execute(host.acquireCommand("invocation-other", "lease-1")), "ALREADY_EXISTS");
  }, 120_000);

  it("migrates a schema-3 state by keeping its records hot", () => {
    const current = createWorkspaceState({
      workspaceId: "workspace-1",
      tenantId: "tenant-1",
      initialRootDigest: rootDigest(0),
    });
    const legacy = structuredClone(current) as unknown as Record<string, unknown>;
    legacy.schemaVersion = 3;
    Reflect.deleteProperty(legacy, "archive");
    Reflect.deleteProperty(legacy, "pinnedSnapshots");
    expect(migrateWorkspaceState(legacy)).toEqual({ state: current, migrated: true });
    expect(migrateWorkspaceState(current)).toEqual({ state: current, migrated: false });
    expect(() => migrateWorkspaceState({ ...legacy, schemaVersion: 2 }))
      .toThrowError(expect.objectContaining({ code: "FAILED_PRECONDITION" }));
  });
});
