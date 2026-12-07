import { describe, expect, it } from "vitest";
import { DurableObject } from "cloudflare:workers";

import { Buffer } from "node:buffer";

import {
  PROTOCOL_MAJOR,
  PROTOCOL_MINOR,
  PROTOCOL_NAME,
  digestBytes,
  digestStructuredValue,
  encodeCanonicalCbor,
  type Digest,
} from "@circulusd/protocol-types";

import {
  AuditCell,
  CELLD_HOST_PROFILE,
  CapabilityGenerationCell,
  ExtensionStateCell,
  REFERENCE_HOST_PROFILE,
  SessionCell,
  UserCell,
  WorkspaceCell,
  auditCellName,
  capabilityGenerationCellName,
  extensionStateCellName,
  sessionCellName,
  userCellName,
  workspaceCellName,
} from "../src/host/index.ts";
import type { AggregateAdapter } from "../src/host/contracts.ts";
import { inlineLegacyCheckpoints } from "./support/legacy-checkpoints.ts";
import { TransactionalAggregateKernel } from "../src/host/kernel.ts";
import { ChunkedAggregateStorage } from "../src/host/storage.ts";
import {
  HOST_RPC_CONTRACTS,
  type HostRpcOperation,
  type HostRpcResponse,
} from "../src/host/rpc.ts";
import {
  AUDIT_EVENT_FUTURE_TOLERANCE_MS,
  applyAuditCommand,
  auditCheckpointSigningMessage,
  auditCheckpointTrustPolicy,
  createAuditState,
  readAuditEntries,
} from "../src/control/index.ts";
import type {
  AuditCommand,
  AuditEntry,
  AuditEventInput,
  AuditReadResult,
  ControlAuthoritySnapshot,
  CreateAuditStateInput,
  CreateCapabilityGenerationStateInput,
  CreateExtensionStateInput,
  CreateUserStateInput,
  ExtensionStateCommand,
  UserCommand,
} from "../src/control/index.ts";
import {
  applySessionCommand,
  checkpointDigest,
  createSessionState,
  turnInputDigest,
  type CreateSessionStateInput,
  type SessionCommand,
  type SessionPublicEventReplay,
} from "../src/session/index.ts";
import type {
  CreateWorkspaceStateInput,
  WorkspaceAuthoritySnapshot,
  WorkspaceCommand,
} from "../src/workspace/index.ts";

interface FakeTransaction {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<boolean>;
}

const FAKE_DURABLE_OBJECT_VALUE_LIMIT = 2_000_000;

class FakeTransactionalStorage {
  readonly values = new Map<string, unknown>();
  revision = 0;
  callbackAttempts = 0;
  forceRetryCount = 0;
  observedGetBytes = 0;
  observedPutBytes = 0;
  private commitGate:
    | {
        reached: () => void;
        wait: Promise<void>;
      }
    | undefined;

  async transaction<T>(callback: (transaction: FakeTransaction) => Promise<T>): Promise<T> {
    for (let attempt = 0; attempt < 32; attempt += 1) {
      const expectedRevision = this.revision;
      const snapshot = new Map<string, unknown>();
      for (const [key, value] of this.values) {
        snapshot.set(key, structuredClone(value));
      }
      const writes = new Map<string, unknown>();
      const deletes = new Set<string>();
      const transaction: FakeTransaction = {
        get: async <Value>(key: string) => {
          const value = deletes.has(key)
            ? undefined
            : writes.has(key)
              ? writes.get(key)
              : snapshot.get(key);
          if (value !== undefined) {
            this.observedGetBytes += encodeCanonicalCbor(value).byteLength;
          }
          return value === undefined ? undefined : structuredClone(value) as Value;
        },
        put: async <Value>(key: string, value: Value) => {
          const encodedBytes = encodeCanonicalCbor(value);
          this.observedPutBytes += encodedBytes.byteLength;
          if (
            new TextEncoder().encode(key).byteLength + encodedBytes.byteLength >
            FAKE_DURABLE_OBJECT_VALUE_LIMIT
          ) {
            throw new Error("fake Durable Object key and value exceed 2 MB");
          }
          deletes.delete(key);
          writes.set(key, structuredClone(value));
        },
        delete: async (key: string) => {
          const existed = writes.delete(key) || snapshot.has(key);
          deletes.add(key);
          return existed;
        },
      };
      this.callbackAttempts += 1;
      const result = await callback(transaction);
      if (this.forceRetryCount > 0) {
        this.forceRetryCount -= 1;
        continue;
      }
      const gate = this.commitGate;
      if (gate !== undefined) {
        this.commitGate = undefined;
        gate.reached();
        await gate.wait;
      }
      if (expectedRevision !== this.revision) {
        continue;
      }
      if (writes.size > 0 || deletes.size > 0) {
        for (const key of deletes) {
          this.values.delete(key);
        }
        for (const [key, value] of writes) {
          this.values.set(key, structuredClone(value));
        }
        this.revision += 1;
      }
      return structuredClone(result);
    }
    throw new Error("fake transaction retry limit exceeded");
  }

  blockNextCommit(): { reached: Promise<void>; release: () => void } {
    let markReached!: () => void;
    let release!: () => void;
    const reached = new Promise<void>((resolve) => {
      markReached = resolve;
    });
    const wait = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.commitGate = { reached: markReached, wait };
    return { reached, release };
  }

  resetObservedIo(): void {
    this.observedGetBytes = 0;
    this.observedPutBytes = 0;
  }

  observedIoBytes(): number {
    return this.observedGetBytes + this.observedPutBytes;
  }

  corruptState(mutator: (state: Record<string, unknown>) => void): void {
    const chunkEntry = [...this.values].find(([, value]) => value instanceof Uint8Array);
    if (chunkEntry !== undefined) {
      const [key, value] = chunkEntry as [string, Uint8Array];
      const corrupted = value.slice();
      corrupted[corrupted.byteLength - 1] ^= 0xff;
      this.values.set(key, corrupted);
      this.revision += 1;
      return;
    }
    const entry = this.values.entries().next().value as [string, unknown] | undefined;
    if (entry === undefined) {
      throw new Error("no stored state to corrupt");
    }
    const [key, value] = entry;
    const record = structuredClone(value) as { state: Record<string, unknown> };
    mutator(record.state);
    this.values.set(key, record);
    this.revision += 1;
  }

  deleteStoredValue(key: string): void {
    if (!this.values.delete(key)) {
      throw new Error(`no stored value for ${key}`);
    }
    this.revision += 1;
  }
}

function stateWith(storage: FakeTransactionalStorage) {
  return { storage };
}

type FakeStateBindingName =
  | "SESSION_CELL"
  | "WORKSPACE_CELL"
  | "USER_CELL"
  | "EXTENSION_STATE_CELL"
  | "CAPABILITY_GENERATION_CELL"
  | "AUDIT_CELL";

function routedCellContext(
  storage: unknown,
  bindingName: FakeStateBindingName,
  logicalName: string,
) {
  const currentId = {
    logicalName,
    equals: (other: unknown) =>
      typeof other === "object" &&
      other !== null &&
      (other as { readonly logicalName?: unknown }).logicalName === logicalName,
    toString: () => `physical:${logicalName}`,
  };
  const namespace = {
    idFromName: (name: string) => ({
      logicalName: name,
      equals: (other: unknown) =>
        typeof other === "object" &&
        other !== null &&
        (other as { readonly logicalName?: unknown }).logicalName === name,
      toString: () => `physical:${name}`,
    }),
  };
  return {
    state: { id: currentId, storage } as never,
    environment: { [bindingName]: namespace },
    route: { currentId, namespace },
  };
}

function rawUserCell(storage: FakeTransactionalStorage): UserCell {
  const route = routedCellContext(
    storage,
    "USER_CELL",
    userCellName("tenant-1", "user-1"),
  );
  return new UserCell(route.state, route.environment, () => 100);
}

function userCell(storage: FakeTransactionalStorage) {
  const cell = rawUserCell(storage);
  return {
    initializeUser: (input: CreateUserStateInput) => hostRpcResult(
      "user.initialize",
      input,
      (request) => cell.initializeUser(request),
    ),
    executeUserCommand: (command: UserCommand) => hostRpcResult(
      "user.execute",
      command,
      (request) => cell.executeUserCommand(request),
    ),
    readUser: (authority: ControlAuthoritySnapshot, now: number) => hostRpcResult(
      "user.read",
      { authority, now },
      (request) => cell.readUser(request),
    ),
  };
}

function hostRpcRequest(
  operation: HostRpcOperation,
  payload: unknown,
  requestId = `request-${operation}`,
) {
  return {
    protocol: PROTOCOL_NAME,
    major: PROTOCOL_MAJOR,
    minor: PROTOCOL_MINOR,
    schemaDigest: HOST_RPC_CONTRACTS[operation].schemaDigest,
    requestId,
    payload,
  };
}

async function hostRpcResult<Result>(
  operation: HostRpcOperation,
  payload: unknown,
  invoke: (request: ReturnType<typeof hostRpcRequest>) => Promise<HostRpcResponse<Result>>,
): Promise<Result> {
  const response = await invoke(hostRpcRequest(operation, payload));
  if (!response.payload.ok) {
    throw Object.assign(new Error(response.payload.error.message), {
      code: response.payload.error.code,
    });
  }
  return response.payload.result as Result;
}

function userInitialization(
  overrides: Partial<CreateUserStateInput> = {},
): CreateUserStateInput {
  return {
    userId: "user-1",
    tenantId: "tenant-1",
    defaultExtensions: [{ id: "official/pdf", version: "1.0.0" }],
    defaultExecutionBackend: "nsjail",
    preferredAgentIsolation: null,
    modelConfiguration: { provider: "lan-model", model: "small" },
    mcpConfiguration: [{ id: "docs", configuration: { enabled: true } }],
    quotaProfile: "standard",
    ...overrides,
  };
}

function userAuthority(
  overrides: Partial<ControlAuthoritySnapshot> = {},
): ControlAuthoritySnapshot {
  return {
    serviceBinding: "state",
    tenantId: "tenant-1",
    actorUserId: "user-1",
    subjectKind: "user",
    subjectId: "user-1",
    roles: ["user"],
    permissions: ["user.preferences.write", "user.read"],
    authorizationGeneration: 1,
    currentAuthorizationGeneration: 1,
    issuedAt: 1,
    expiresAt: 10_000,
    ...overrides,
  };
}

function sessionAuthority(
  overrides: Partial<ControlAuthoritySnapshot> = {},
): ControlAuthoritySnapshot {
  return {
    serviceBinding: "state",
    tenantId: "tenant-1",
    actorUserId: "user-1",
    subjectKind: "session",
    subjectId: "session-1",
    roles: ["user"],
    permissions: ["session.read"],
    authorizationGeneration: 6,
    currentAuthorizationGeneration: 6,
    issuedAt: 1,
    expiresAt: 10_000,
    ...overrides,
  };
}

function userCommand(
  commandId = "command-preferences-1",
  overrides: Partial<UserCommand> = {},
): UserCommand {
  return {
    kind: "replace_preferences",
    commandId,
    expectedRevision: 0,
    now: 10,
    authority: userAuthority(),
    defaultExtensions: [{ id: "official/code", version: "2.0.0" }],
    defaultExecutionBackend: "docker",
    preferredAgentIsolation: {
      processScope: "tenant",
      outerIsolation: "none",
    },
    modelConfiguration: { provider: "lan-model", model: "large" },
    mcpConfiguration: [{ id: "search", configuration: { enabled: true } }],
    ...overrides,
  } as UserCommand;
}

const digest = (character: string): Digest =>
  `sha256:${character.repeat(64)}` as Digest;

function sessionInitialization(): CreateSessionStateInput {
  return {
    sessionId: "session-1",
    tenantId: "tenant-1",
    userId: "user-1",
    workspaceId: "workspace-1",
    runtimeRevisionDigest: digest("1"),
    policySnapshotDigest: digest("2"),
    emergencyOverlayDigest: digest("3"),
    engineKind: "low-level",
    adapterAbiVersion: 1,
    checkpointSchemaVersion: 1,
    placementGeneration: 4,
    sandboxGeneration: 5,
    authorizationGeneration: 6,
  };
}

async function enqueueSessionCommand(
  overrides: {
    readonly commandId?: string;
    readonly expectedEventSequence?: number;
    readonly transactionTime?: number;
    readonly turnId?: string;
    readonly message?: string;
    readonly idempotencyKeyDigest?: Digest;
    readonly requestDigest?: Digest;
    readonly authorizationGeneration?: number;
    readonly turnLeaseGeneration?: number;
    readonly leaseExpiresAt?: number;
  } = {},
): Promise<SessionCommand> {
  const turnId = overrides.turnId ?? "turn-1";
  const input = { message: overrides.message ?? "hello" };
  const payloadBytes = new TextEncoder().encode(`genesis:${turnId}`);
  return {
    kind: "enqueue_turn",
    commandId: overrides.commandId ?? "enqueue-1",
    expectedEventSequence: overrides.expectedEventSequence ?? 0,
    transactionTime: overrides.transactionTime ?? 100,
    turnId,
    input,
    inputDigest: await turnInputDigest(input),
    genesisCheckpoint: {
      kind: "genesis",
      engineKind: "low-level",
      adapterAbiVersion: 1,
      checkpointSchemaVersion: 1,
      runtimeRevisionDigest: digest("1"),
      sessionId: "session-1",
      turnId,
      checkpointSequence: 0,
      predecessorDigest: null,
      payloadEncoding: "opaque-v1",
      payloadBytes,
      payloadDigest: await digestBytes(payloadBytes),
    },
    turnLeaseGeneration: overrides.turnLeaseGeneration ?? 10,
    leaseExpiresAt: overrides.leaseExpiresAt ?? 1_000,
    publicAdmission: {
      authorizationGeneration: overrides.authorizationGeneration ?? 6,
      idempotencyKeyDigest: overrides.idempotencyKeyDigest ?? digest("a"),
      requestDigest: overrides.requestDigest ?? digest("b"),
    },
  };
}

function sessionCell(
  storage: FakeTransactionalStorage,
  clock: () => number = () => 200,
): SessionCell {
  const route = routedCellContext(
    storage,
    "SESSION_CELL",
    sessionCellName("tenant-1", "session-1"),
  );
  // Authority/expiry decisions now use the cell's trusted host clock rather than
  // the command-embedded time; pin it so admission/commit against the fixtures'
  // synthetic lease times (leaseExpiresAt 1000) stays deterministic.
  return new SessionCell(route.state, route.environment, clock);
}

function readSessionPublicEvents(
  cell: SessionCell,
  payload: {
    readonly authority: ControlAuthoritySnapshot;
    readonly now: number;
    readonly afterSequence: number;
    readonly limit: number;
  },
): Promise<SessionPublicEventReplay> {
  return hostRpcResult(
    "session.read-events",
    payload,
    (request) => cell.readSessionEvents(request),
  );
}

function workspaceInitialization(): CreateWorkspaceStateInput {
  return {
    workspaceId: "workspace-1",
    tenantId: "tenant-1",
    initialRootDigest: digest("0"),
  };
}

function workspaceAuthority(
  overrides: Partial<WorkspaceAuthoritySnapshot> = {},
): WorkspaceAuthoritySnapshot {
  return {
    purpose: "admission",
    serviceBinding: "workspace",
    tenantId: "tenant-1",
    userId: "user-1",
    sessionId: "session-workspace-1",
    workspaceId: "workspace-1",
    turnId: "turn-workspace-1",
    runtimeRevision: "runtime-1",
    policySnapshotDigest: digest("4"),
    emergencyOverlayDigest: digest("5"),
    effectivePermissions: ["workspace.read", "workspace.write"],
    sessionStatus: "active",
    turnStatus: "active",
    turnLeaseActive: true,
    turnLeaseExpiresAt: 10_000,
    effectStatus: "dispatched",
    effectService: "workspace",
    effectOperation: "workspace.commit",
    effectId: "effect-workspace-1",
    invocationId: "invocation-workspace-1",
    requestDigest: digest("6"),
    replayPolicy: "idempotency-key",
    dispatchAttempt: 1,
    turnLeaseGeneration: 3,
    placementGeneration: 5,
    sandboxGeneration: 7,
    sandboxId: "sandbox-workspace-1",
    backend: "nsjail",
    authorizationGeneration: 11,
    issuedAt: 0,
    expiresAt: 10_000,
    ...overrides,
  };
}

function acquireWorkspaceCommand(): WorkspaceCommand {
  return {
    kind: "acquire_write_lease",
    expectedEventSequence: 0,
    now: 100,
    authority: workspaceAuthority(),
    requestedLeaseId: "lease-workspace-1",
    sandboxId: "sandbox-workspace-1",
    backend: "nsjail",
    projectionGeneration: 13,
    requestedLeaseTtlMs: 200,
    requestedMaximumHoldMs: 500,
    acquireDeadline: 1_000,
    waitPolicy: "queue",
  };
}

function extensionInitialization(): CreateExtensionStateInput {
  return {
    tenantId: "tenant-1",
    scopeKind: "workspace",
    scopeId: "workspace-1",
    extensionId: "official/pdf",
    extensionSchemaVersion: 1,
    stateGeneration: 1,
    predecessor: null,
    value: { outputFormat: "pdf" },
  };
}

function extensionAuthority(
  permissions: ControlAuthoritySnapshot["permissions"],
): ControlAuthoritySnapshot {
  return {
    serviceBinding: "state",
    tenantId: "tenant-1",
    actorUserId: "admin-1",
    subjectKind: "workspace",
    subjectId: "workspace-1",
    roles: ["tenant-admin"],
    permissions,
    authorizationGeneration: 4,
    currentAuthorizationGeneration: 4,
    issuedAt: 1,
    expiresAt: 10_000,
  };
}

function generationInitialization(): CreateCapabilityGenerationStateInput {
  return {
    tenantId: "tenant-1",
    subjectKind: "workspace",
    subjectId: "workspace-1",
    generationKind: "workspace-security",
    initialGeneration: 7,
  };
}

/** The Audit cell clock: inside the fixture authorities' validity. */
const auditClock = () => 10;

function auditInitialization(): CreateAuditStateInput {
  return { tenantId: "tenant-1" };
}

function auditAuthority(
  permissions: ControlAuthoritySnapshot["permissions"] = ["audit.append", "audit.read"],
): ControlAuthoritySnapshot {
  return {
    serviceBinding: "state",
    tenantId: "tenant-1",
    actorUserId: "admin-1",
    subjectKind: "tenant",
    subjectId: "tenant-1",
    roles: ["tenant-admin"],
    permissions,
    authorizationGeneration: 3,
    currentAuthorizationGeneration: 3,
    issuedAt: 1,
    expiresAt: 10_000,
  };
}

function auditReadEntries(result: AuditReadResult): AuditEntry[] {
  if (result.kind !== "entries") {
    throw new Error(`expected retained audit entries, got ${result.kind}`);
  }
  return result.entries;
}

function auditEvent(): AuditEventInput {
  return {
    timestamp: 100,
    actorUserId: "admin-1",
    eventType: "host.command",
    result: "success",
    correlation: {
      userId: "user-1",
      sessionId: null,
      turnId: null,
      effectId: null,
      runtimeRevision: null,
      workspaceId: "workspace-1",
      agentShardId: null,
      placementGeneration: null,
      executionBackend: null,
      executionEnvironmentRevision: null,
      sandboxId: null,
      sandboxGeneration: null,
      invocationId: "audit-invocation-1",
    },
    metadata: { source: "host-test" },
  };
}

const auditCheckpointKeys = await crypto.subtle.generateKey(
  { name: "Ed25519" },
  true,
  ["sign", "verify"],
) as CryptoKeyPair;
const auditCheckpointPublicKey = new Uint8Array(
  await crypto.subtle.exportKey("raw", auditCheckpointKeys.publicKey),
);
const AUDIT_RETENTION_PERMISSIONS: ControlAuthoritySnapshot["permissions"] = [
  "audit.append",
  "audit.checkpoint",
  "audit.prune",
  "audit.read",
];

function hexBytes(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

const AUDIT_CHECKPOINT_KEYS = JSON.stringify({
  keys: [{ keyId: "checkpoint-v1", publicKeyHex: hexBytes(auditCheckpointPublicKey) }],
});

async function auditHarness(
  options: {
    readonly checkpointKeys?: unknown;
    readonly signer?: CryptoKeyPair;
    readonly clock?: () => number;
    /** Reopens the cell over an existing harness's storage. */
    readonly storage?: FakeTransactionalStorage;
  } = {},
) {
  const storage = options.storage ?? new FakeTransactionalStorage();
  const route = routedCellContext(storage, "AUDIT_CELL", auditCellName("tenant-1"));
  const checkpointKeys = Object.hasOwn(options, "checkpointKeys")
    ? options.checkpointKeys
    : AUDIT_CHECKPOINT_KEYS;
  const signer = options.signer ?? auditCheckpointKeys;
  const signerPublicKey = new Uint8Array(await crypto.subtle.exportKey("raw", signer.publicKey));
  const cell = new AuditCell(route.state, {
    ...route.environment,
    ...(checkpointKeys === undefined
      ? {}
      : { CIRCULUSD_STATE_AUDIT_CHECKPOINT_KEYS: checkpointKeys }),
  } as never, options.clock ?? auditClock);
  await hostRpcResult(
    "audit.initialize",
    auditInitialization(),
    (request) => cell.initializeAudit(request),
  );
  const execute = (command: AuditCommand) => hostRpcResult(
    "audit.execute",
    command,
    (request) => cell.executeAuditCommand(request),
  );
  const status = () => hostRpcResult(
    "audit.status",
    { authority: auditAuthority(["audit.read"]), now: 1_000 },
    (request) => cell.readAuditStatus(request),
  );
  const readResult = (afterSequence: number, limit: number) => hostRpcResult(
    "audit.read",
    { afterSequence, limit, authority: auditAuthority(["audit.read"]), now: 1_000 },
    (request) => cell.readAuditEntries(request),
  );
  const appendCommand = (
    expectedSequence: number,
    metadata: AuditEventInput["metadata"] = { source: "host-test" },
  ): AuditCommand => ({
    kind: "append_audit_event",
    commandId: `audit-retention-${expectedSequence}`,
    expectedSequence,
    now: 100 + expectedSequence,
    authority: auditAuthority(),
    event: { ...auditEvent(), timestamp: 100 + expectedSequence, metadata },
  });
  const checkpointCommand = async (
    expectedSequence: number,
    throughSequence: number,
    throughHash: Digest,
    forgeSignature = false,
  ): Promise<AuditCommand> => {
    const keyId = "checkpoint-v1";
    const message = await auditCheckpointSigningMessage(
      "tenant-1",
      throughSequence,
      throughHash,
      keyId,
    );
    const signature = new Uint8Array(
      await crypto.subtle.sign({ name: "Ed25519" }, signer.privateKey, message),
    );
    if (forgeSignature) {
      signature[0] ^= 0xff;
    }
    return {
      kind: "record_audit_checkpoint",
      commandId: `audit-checkpoint-${throughSequence}`,
      expectedSequence,
      now: 100 + expectedSequence,
      authority: auditAuthority(AUDIT_RETENTION_PERMISSIONS),
      checkpoint: {
        throughSequence,
        throughHash,
        keyId,
        publicKey: signerPublicKey,
        signature,
      },
    };
  };
  const pruneCommand = (
    expectedSequence: number,
    checkpointSequence: number,
    throughSequence: number,
    throughHash: Digest,
    permissions: ControlAuthoritySnapshot["permissions"] = AUDIT_RETENTION_PERMISSIONS,
    commandId = `audit-prune-${throughSequence}`,
  ): AuditCommand => ({
    kind: "prune_audit_prefix",
    commandId,
    expectedSequence,
    now: 100 + expectedSequence,
    authority: auditAuthority(permissions),
    checkpointSequence,
    throughSequence,
    throughHash,
  });
  return {
    storage,
    execute,
    status,
    readResult,
    read: async (afterSequence: number, limit: number) =>
      auditReadEntries(await readResult(afterSequence, limit)),
    appendCommand,
    checkpointCommand,
    pruneCommand,
    append: (
      expectedSequence: number,
      metadata?: AuditEventInput["metadata"],
    ) => execute(appendCommand(expectedSequence, metadata)),
    checkpoint: async (
      throughSequence: number,
      throughHash: Digest,
      options: { readonly forgeSignature?: boolean; readonly expectedSequence?: number } = {},
    ) => {
      const expectedSequence = options.expectedSequence ?? (await status()).sequence;
      const result = await execute(await checkpointCommand(
        expectedSequence,
        throughSequence,
        throughHash,
        options.forgeSignature,
      ));
      return { replayed: result.replayed, sequence: result.outcome.sequence };
    },
    prune: async (
      checkpointSequence: number,
      throughSequence: number,
      throughHash: Digest,
      permissions?: ControlAuthoritySnapshot["permissions"],
      commandId?: string,
    ) => execute(pruneCommand(
      (await status()).sequence,
      checkpointSequence,
      throughSequence,
      throughHash,
      permissions,
      commandId,
    )),
  };
}

describe("command host transactional kernel", () => {
  it("labels reference and unqualified celld profiles without production claims", () => {
    expect(REFERENCE_HOST_PROFILE).toMatchObject({
      productionEligible: false,
      processLocal: true,
      restartPersistence: false,
    });
    expect(CELLD_HOST_PROFILE).toMatchObject({
      productionEligible: false,
      conformanceClaimed: false,
    });
    expect(SessionCell.hostProfile).toBe(CELLD_HOST_PROFILE);
    expect(SessionCell.hostProfile.productionEligible).toBe(false);
    expect(SessionCell.hostProfile.conformanceClaimed).toBe(false);
    expect(sessionCellName("tenant/a", "session-b")).not.toBe(
      sessionCellName("tenant", "a/session-b"),
    );
    expect(userCellName("tenant-1", "user-1")).toBe(
      userCellName("tenant-1", "user-1"),
    );
  });

  it("fails closed without transactional storage or initialization", async () => {
    expect(() => new UserCell(null as never)).toThrowError(
      expect.objectContaining({ code: "STORAGE_CONTRACT" }),
    );
    expect(() => new UserCell({ storage: {} } as never)).toThrowError(
      expect.objectContaining({ code: "STORAGE_CONTRACT" }),
    );
    const bypassRoute = routedCellContext(
      {
        transaction: async () => ({ version: 0, replayed: false }),
      },
      "USER_CELL",
      userCellName("tenant-1", "user-1"),
    );
    const bypassed = new UserCell(bypassRoute.state, bypassRoute.environment, () => 100);
    await expect(hostRpcResult(
      "user.initialize",
      userInitialization(),
      (request) => bypassed.initializeUser(request),
    )).rejects.toMatchObject({ code: "STORAGE_CONTRACT" });

    const storage = new FakeTransactionalStorage();
    const cell = userCell(storage);
    await expect(cell.executeUserCommand(userCommand())).rejects.toMatchObject({
      code: "NOT_INITIALIZED",
    });
    expect(storage.values.size).toBe(0);
  });

  it("initializes exactly once and binds the canonical initialization digest", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = userCell(storage);
    const initialization = userInitialization();

    const results = await Promise.all([
      cell.initializeUser(initialization),
      cell.initializeUser(structuredClone(initialization)),
    ]);
    expect(results.map((result) => result.replayed).sort()).toEqual([false, true]);
    expect(results.every((result) => result.version === 0)).toBe(true);
    expect(storage.values.size).toBe(3);

    initialization.modelConfiguration = { provider: "tampered" };
    const stored = await cell.readUser(userAuthority({ permissions: ["user.read"] }), 10);
    expect(stored.modelConfiguration).toEqual({ provider: "lan-model", model: "small" });

    await expect(
      cell.initializeUser(userInitialization({ quotaProfile: "different" })),
    ).rejects.toMatchObject({ code: "INITIALIZATION_CONFLICT" });
  });

  it("does not recreate an aggregate after either durable header key is lost", async () => {
    for (const lostSuffix of [
      ".aggregate.v2.manifest",
      ".aggregate.v2.anchor",
    ]) {
      const storage = new FakeTransactionalStorage();
      const cell = userCell(storage);
      await cell.initializeUser(userInitialization());
      await cell.executeUserCommand(userCommand(`header-loss-${lostSuffix}`));
      const lostKey = [...storage.values.keys()].find((key) =>
        key.endsWith(lostSuffix));
      expect(lostKey).toBeDefined();
      storage.values.delete(lostKey!);
      storage.revision += 1;

      await expect(
        cell.initializeUser(userInitialization()),
      ).rejects.toMatchObject({ code: "CORRUPT_STATE" });
      expect(storage.values.has(lostKey!)).toBe(false);
    }
  });

  it("binds initialization replay to the exact canonical input, not only derived state", async () => {
    interface State {
      readonly version: number;
      readonly value: string;
    }
    interface Initialization {
      readonly value: string;
    }
    const adapter: AggregateAdapter<State, Initialization, null, null> = {
      kind: "initialization-binding-test",
      create: (input) => ({ version: 0, value: input.value }),
      validate: () => undefined,
      apply: async (state) => ({ state, outcome: null, replayed: true }),
      version: (state) => state.version,
    };
    const kernel = new TransactionalAggregateKernel(
      stateWith(new FakeTransactionalStorage()),
      adapter,
    );
    await expect(kernel.initialize({ value: "same-derived-state" })).resolves.toMatchObject({
      replayed: false,
    });
    await expect(kernel.initialize({
      value: "same-derived-state",
      ignoredByCreate: true,
    } as Initialization)).rejects.toMatchObject({ code: "INITIALIZATION_CONFLICT" });
  });

  it("lets one simultaneous conflicting initialization win", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = userCell(storage);
    const results = await Promise.allSettled([
      cell.initializeUser(userInitialization()),
      cell.initializeUser(userInitialization({ quotaProfile: "restricted" })),
    ]);
    expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    const rejection = results.find((result) => result.status === "rejected");
    expect(rejection).toMatchObject({
      status: "rejected",
      reason: expect.objectContaining({ code: "INITIALIZATION_CONFLICT" }),
    });
    expect(storage.values.size).toBe(3);
  });

  it("serializes simultaneous commands without a lost update", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = userCell(storage);
    await cell.initializeUser(userInitialization());

    const command = userCommand();
    const results = await Promise.all([
      cell.executeUserCommand(command),
      cell.executeUserCommand(structuredClone(command)),
    ]);
    expect(results.map((result) => result.replayed).sort()).toEqual([false, true]);
    expect(results.every((result) => result.version === 1)).toBe(true);
    expect(storage.values.size).toBe(3);

    const snapshot = await cell.readUser(userAuthority({ permissions: ["user.read"] }), 20);
    expect(snapshot.revision).toBe(1);
    expect(snapshot.commandReceipts).toHaveLength(1);

    await expect(
      cell.executeUserCommand(userCommand("command-preferences-1", {
        defaultExecutionBackend: "firecracker",
      })),
    ).rejects.toMatchObject({ code: "IDEMPOTENCY_CONFLICT" });
  });

  it("allows one of two distinct CAS contenders and rejects the stale writer", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = userCell(storage);
    await cell.initializeUser(userInitialization());

    const contenders = await Promise.allSettled([
      cell.executeUserCommand(userCommand("contender-a")),
      cell.executeUserCommand(userCommand("contender-b", {
        defaultExecutionBackend: "firecracker",
      })),
    ]);
    expect(contenders.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    const rejection = contenders.find((result) => result.status === "rejected");
    expect(rejection).toMatchObject({
      status: "rejected",
      reason: expect.objectContaining({ code: "CONFLICT" }),
    });
    const snapshot = await cell.readUser(userAuthority({ permissions: ["user.read"] }), 20);
    expect(snapshot.revision).toBe(1);
    expect(snapshot.commandReceipts).toHaveLength(1);
  });

  it("rolls back failed applies and deterministically survives a transaction retry", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = userCell(storage);
    await cell.initializeUser(userInitialization());

    await expect(
      cell.executeUserCommand(userCommand("stale", { expectedRevision: 9 })),
    ).rejects.toMatchObject({ code: "CONFLICT" });
    let snapshot = await cell.readUser(userAuthority({ permissions: ["user.read"] }), 20);
    expect(snapshot.revision).toBe(0);
    expect(snapshot.commandReceipts).toEqual([]);

    const attemptsBefore = storage.callbackAttempts;
    storage.forceRetryCount = 1;
    const committed = await cell.executeUserCommand(userCommand("retried"));
    expect(committed).toMatchObject({ version: 1, replayed: false });
    expect(storage.callbackAttempts - attemptsBefore).toBe(2);
    snapshot = await cell.readUser(userAuthority({ permissions: ["user.read"] }), 20);
    expect(snapshot.revision).toBe(1);
    expect(snapshot.commandReceipts).toHaveLength(1);
  });

  it("samples authoritative host time again when a storage transaction retries", async () => {
    interface State {
      readonly version: number;
      readonly observedTransactionTime: number | null;
    }
    const observedTimes: number[] = [];
    const clockValues = [100, 200];
    const adapter: AggregateAdapter<State, State, null, number> = {
      kind: "host-clock-retry-test",
      create: (input) => input,
      validate: () => undefined,
      apply: async (state, _command, context) => {
        observedTimes.push(context.transactionTime);
        return {
          state: {
            version: state.version + 1,
            observedTransactionTime: context.transactionTime,
          },
          outcome: context.transactionTime,
          replayed: false,
        };
      },
      version: (state) => state.version,
    };
    const storage = new FakeTransactionalStorage();
    const kernel = new TransactionalAggregateKernel(
      stateWith(storage),
      adapter,
      undefined,
      () => clockValues.shift() ?? 300,
    );
    await kernel.initialize({ version: 0, observedTransactionTime: null });
    storage.forceRetryCount = 1;

    await expect(kernel.execute(null)).resolves.toMatchObject({
      outcome: 200,
      version: 1,
    });
    expect(observedTimes).toEqual([100, 200]);
    await expect(kernel.query(null, (state) => state)).resolves.toEqual({
      version: 1,
      observedTransactionTime: 200,
    });
  });

  it("rejects a replay result that changes the supposedly committed state", async () => {
    interface State {
      readonly version: number;
      readonly value: number;
    }
    const adapter: AggregateAdapter<State, State, null, { readonly value: number }> = {
      kind: "replay-state-test",
      create: (input) => input,
      validate: () => undefined,
      apply: async (state) => ({
        state: { version: state.version + 1, value: state.value + 1 },
        outcome: { value: state.value + 1 },
        replayed: true,
      }),
      version: (state) => state.version,
    };
    const kernel = new TransactionalAggregateKernel(
      stateWith(new FakeTransactionalStorage()),
      adapter,
    );
    await kernel.initialize({ version: 0, value: 0 });
    await expect(kernel.execute(null)).rejects.toMatchObject({
      code: "INVALID_AGGREGATE_OUTPUT",
    });
    await expect(kernel.query(null, (state) => state)).resolves.toEqual({
      version: 0,
      value: 0,
    });
  });

  it("chunks valid aggregates below the DO value limit and atomically deletes stale chunks", async () => {
    interface State {
      readonly version: number;
      readonly payload: Uint8Array;
    }
    const adapter: AggregateAdapter<State, State, Uint8Array, number> = {
      kind: "chunked-state-test",
      create: (input) => input,
      validate: (state) => {
        if (
          !Number.isSafeInteger(state.version) ||
          state.version < 0 ||
          !(state.payload instanceof Uint8Array) ||
          state.payload.byteLength > 4 * 1_048_576
        ) {
          throw new Error("invalid chunk test state");
        }
      },
      apply: async (state, payload) => ({
        state: { version: state.version + 1, payload },
        outcome: payload.byteLength,
        replayed: false,
      }),
      version: (state) => state.version,
    };
    const storage = new FakeTransactionalStorage();
    const kernel = new TransactionalAggregateKernel(stateWith(storage), adapter);
    const largePayload = new Uint8Array(2_500_000).fill(7);

    await expect(
      kernel.initialize({ version: 0, payload: largePayload }),
    ).resolves.toEqual({ version: 0, replayed: false });
    expect(storage.values.size).toBeGreaterThan(2);
    for (const [key, value] of storage.values) {
      const encodedValueBytes = value instanceof Uint8Array
        ? value.byteLength + 9
        : encodeCanonicalCbor(value).byteLength;
      expect(new TextEncoder().encode(key).byteLength + encodedValueBytes).toBeLessThanOrEqual(
        FAKE_DURABLE_OBJECT_VALUE_LIMIT,
      );
    }

    const smallStorage = new FakeTransactionalStorage();
    const smallKernel = new TransactionalAggregateKernel(stateWith(smallStorage), adapter);
    await smallKernel.initialize({ version: 0, payload: new Uint8Array([9]) });
    const staleChunkKeys = [...smallStorage.values]
      .filter(([, value]) => value instanceof Uint8Array)
      .map(([key]) => key);
    await expect(smallKernel.execute(new Uint8Array([1, 2, 3]))).resolves.toMatchObject({
      version: 1,
      outcome: 3,
    });
    expect(smallStorage.values.size).toBe(3);
    expect(staleChunkKeys.every((key) => !smallStorage.values.has(key))).toBe(true);

    const chunkKey = [...smallStorage.values].find(
      ([, value]) => value instanceof Uint8Array,
    )?.[0];
    expect(chunkKey).toBeDefined();
    smallStorage.deleteStoredValue(chunkKey!);
    await expect(smallKernel.query(null, (state) => state)).rejects.toMatchObject({
      code: "CORRUPT_STATE",
    });
  }, 30_000);

  it("rejects an aggregate that cannot be decoded within the host item budget", async () => {
    interface State {
      readonly version: number;
      readonly payload: readonly null[];
    }
    const adapter: AggregateAdapter<State, State, null, null> = {
      kind: "item-budget-test",
      create: (input) => input,
      validate: (state) => {
        if (state.version !== 0 || !Array.isArray(state.payload)) {
          throw new Error("invalid item budget test state");
        }
      },
      apply: async (state) => ({ state, outcome: null, replayed: true }),
      version: (state) => state.version,
    };
    const storage = new FakeTransactionalStorage();
    const kernel = new TransactionalAggregateKernel(stateWith(storage), adapter);

    await expect(
      kernel.initialize({
        version: 0,
        payload: Array.from({ length: 100_000 }, () => null),
      }),
    ).rejects.toMatchObject({ code: "INVALID_AGGREGATE_OUTPUT" });
    expect(storage.values.size).toBe(0);
  }, 30_000);

  it("keeps aggregate records below the 128 MiB isolate amplification budget", async () => {
    interface State {
      readonly version: number;
      readonly payload: Uint8Array;
    }
    const adapter: AggregateAdapter<State, State, null, null> = {
      kind: "isolate-memory-budget-test",
      create: (input) => input,
      validate: () => undefined,
      apply: async (state) => ({ state, outcome: null, replayed: true }),
      version: (state) => state.version,
    };
    const storage = new FakeTransactionalStorage();
    const kernel = new TransactionalAggregateKernel(stateWith(storage), adapter);

    await expect(
      kernel.initialize({
        version: 0,
        payload: new Uint8Array(5 * 1_048_576),
      }),
    ).rejects.toMatchObject({ code: "INVALID_AGGREGATE_OUTPUT" });
    expect(storage.values.size).toBe(0);
  }, 30_000);

  it("persists, reads back, and garbage-collects externalized payload blobs (storage stage B)", async () => {
    interface BlobState {
      readonly version: number;
      readonly refs: readonly Digest[];
    }
    interface BlobCommand {
      readonly add: readonly Uint8Array[];
      readonly keep: readonly Digest[];
    }
    const adapter: AggregateAdapter<BlobState, BlobState, BlobCommand, null> = {
      kind: "blob-externalization-test",
      create: (input) => ({ version: input.version, refs: input.refs }),
      validate: (state) => {
        if (typeof state.version !== "number" || !Array.isArray(state.refs)) {
          throw new Error("invalid blob test state");
        }
      },
      apply: async (state, command) => {
        const blobs = new Map<Digest, Uint8Array>();
        const created: Digest[] = [];
        for (const bytes of command.add) {
          const digest = await digestBytes(bytes);
          blobs.set(digest, bytes);
          created.push(digest);
        }
        const referencedBlobs = [...command.keep, ...created];
        return {
          state: { version: state.version + 1, refs: referencedBlobs },
          outcome: null,
          replayed: false,
          blobs,
          referencedBlobs,
        };
      },
      version: (state) => state.version,
    };
    const storage = new FakeTransactionalStorage();
    const kernel = new TransactionalAggregateKernel(stateWith(storage), adapter);
    const reader = new ChunkedAggregateStorage<BlobState>(adapter.kind, adapter.validate);
    const blobKeys = () =>
      [...storage.values.keys()].filter((key) =>
        key.startsWith("circulusd.state-app.aggregate.v2.blob."),
      );

    await kernel.initialize({ version: 0, refs: [] });
    expect(blobKeys()).toHaveLength(0);

    // A 1.5 MiB payload frames into two blob chunks and reads back byte-identically.
    const first = new Uint8Array(1_500_000).fill(7);
    const firstDigest = await digestBytes(first);
    await kernel.execute({ add: [first], keep: [] });
    expect(blobKeys()).toHaveLength(2);
    const readFirst = await storage.transaction((tx) => reader.readBlob(tx, firstDigest));
    expect(Buffer.compare(readFirst!, first)).toBe(0);

    // A second turn carries the first blob (without re-providing its bytes) and adds
    // a second; both are readable and the carried blob was not rewritten.
    const second = new Uint8Array(400_000).fill(9);
    const secondDigest = await digestBytes(second);
    await kernel.execute({ add: [second], keep: [firstDigest] });
    const carriedFirst = await storage.transaction((tx) => reader.readBlob(tx, firstDigest));
    const readSecond = await storage.transaction((tx) => reader.readBlob(tx, secondDigest));
    expect(Buffer.compare(carriedFirst!, first)).toBe(0);
    expect(Buffer.compare(readSecond!, second)).toBe(0);
    expect(blobKeys()).toHaveLength(3);

    // Dropping every reference deletes the blobs (set membership is the refcount).
    await kernel.execute({ add: [], keep: [] });
    expect(blobKeys()).toHaveLength(0);
    expect(await storage.transaction((tx) => reader.readBlob(tx, firstDigest))).toBeUndefined();
    expect(await storage.transaction((tx) => reader.readBlob(tx, secondDigest))).toBeUndefined();
  }, 30_000);

  it("rejects an aggregate that references a blob whose bytes it did not provide", async () => {
    interface BlobState {
      readonly version: number;
    }
    const orphan = await digestBytes(new Uint8Array([1, 2, 3]));
    const adapter: AggregateAdapter<BlobState, BlobState, null, null> = {
      kind: "blob-missing-bytes-test",
      create: (input) => input,
      validate: () => undefined,
      apply: async (state) => ({
        state: { version: state.version + 1 },
        outcome: null,
        replayed: false,
        blobs: new Map<Digest, Uint8Array>(),
        referencedBlobs: [orphan],
      }),
      version: (state) => state.version,
    };
    const storage = new FakeTransactionalStorage();
    const kernel = new TransactionalAggregateKernel(stateWith(storage), adapter);
    await kernel.initialize({ version: 0 });

    await expect(kernel.execute(null)).rejects.toMatchObject({
      code: "INVALID_AGGREGATE_OUTPUT",
    });
  });

  it("rejects an aggregate blob whose bytes do not hash to its claimed digest", async () => {
    interface BlobState {
      readonly version: number;
    }
    const claimed = await digestBytes(new Uint8Array([1, 2, 3]));
    const adapter: AggregateAdapter<BlobState, BlobState, null, null> = {
      kind: "blob-digest-mismatch-test",
      create: (input) => input,
      validate: () => undefined,
      apply: async (state) => ({
        state: { version: state.version + 1 },
        outcome: null,
        replayed: false,
        // The bytes hash to a different digest than the key claims.
        blobs: new Map<Digest, Uint8Array>([[claimed, new Uint8Array([9, 9, 9])]]),
        referencedBlobs: [claimed],
      }),
      version: (state) => state.version,
    };
    const storage = new FakeTransactionalStorage();
    const kernel = new TransactionalAggregateKernel(stateWith(storage), adapter);
    await kernel.initialize({ version: 0 });

    await expect(kernel.execute(null)).rejects.toMatchObject({
      code: "INVALID_AGGREGATE_OUTPUT",
    });
  });

  it("preserves the aggregate depth-64 contract inside the storage record wrapper", async () => {
    interface State {
      readonly version: number;
      readonly payload: Record<string, unknown>;
    }
    const adapter: AggregateAdapter<State, State, null, null> = {
      kind: "record-depth-headroom-test",
      create: (input) => input,
      validate: (state) => {
        encodeCanonicalCbor(state, { maxDepth: 64 });
      },
      apply: async (state) => ({ state, outcome: null, replayed: true }),
      version: (state) => state.version,
    };
    const payload: Record<string, unknown> = {};
    let cursor = payload;
    for (let depth = 0; depth < 63; depth += 1) {
      const next: Record<string, unknown> = {};
      cursor.next = next;
      cursor = next;
    }
    const storage = new FakeTransactionalStorage();
    const kernel = new TransactionalAggregateKernel(stateWith(storage), adapter);

    await expect(kernel.initialize({ version: 0, payload })).resolves.toEqual({
      version: 0,
      replayed: false,
    });
    await expect(kernel.query(null, (state) => state)).resolves.toEqual({
      version: 0,
      payload,
    });
  });

  it("does not expose aliased outcomes or return before commit", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = userCell(storage);
    await cell.initializeUser(userInitialization());

    const gate = storage.blockNextCommit();
    let settled = false;
    const pending = cell.executeUserCommand(userCommand()).finally(() => {
      settled = true;
    });
    await gate.reached;
    expect(settled).toBe(false);
    gate.release();
    const committed = await pending;
    (committed.outcome as { kind: string }).kind = "tampered";

    const replayed = await cell.executeUserCommand(userCommand());
    expect(replayed.outcome).toEqual({ kind: "preferences_replaced", revision: 1 });
  });

  it("enforces structured-clone inputs and detects stored corruption", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = userCell(storage);
    await cell.initializeUser(userInitialization());
    const attemptsBefore = storage.callbackAttempts;

    await expect(
      cell.executeUserCommand({ ...userCommand(), uncloneable: () => undefined } as never),
    ).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    await expect(
      cell.executeUserCommand({ ...userCommand(), uncloneable: () => undefined } as never),
    ).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    expect(storage.callbackAttempts).toBe(attemptsBefore);

    storage.corruptState((state) => {
      state.schemaVersion = 999;
    });
    await expect(
      cell.readUser(userAuthority({ permissions: ["user.read"] }), 20),
    ).rejects.toMatchObject({ code: "CORRUPT_STATE" });
  });
});

describe("named aggregate cells", () => {
  it("exports current Durable Object RPC endpoint classes", () => {
    for (const Cell of [
      SessionCell,
      WorkspaceCell,
      UserCell,
      ExtensionStateCell,
      CapabilityGenerationCell,
      AuditCell,
    ]) {
      expect(DurableObject.prototype.isPrototypeOf(Cell.prototype)).toBe(true);
    }
  });

  it("exposes only versioned operation envelopes at the Durable Object RPC boundary", async () => {
    const rawStorage = new FakeTransactionalStorage();
    const rawResponse = await rawUserCell(rawStorage).initializeUser(
      userInitialization() as never,
    );
    expect(rawResponse).toMatchObject({
      protocol: PROTOCOL_NAME,
      major: PROTOCOL_MAJOR,
      minor: PROTOCOL_MINOR,
      schemaDigest: HOST_RPC_CONTRACTS["user.initialize"].schemaDigest,
      requestId: "invalid-request",
      payload: { ok: false, error: { code: "INVALID_ARGUMENT" } },
    });
    expect(rawStorage.values.size).toBe(0);

    const storage = new FakeTransactionalStorage();
    const response = await rawUserCell(storage).initializeUser(
      hostRpcRequest("user.initialize", userInitialization(), "request-user-init") as never,
    );
    expect(response).toMatchObject({
      protocol: PROTOCOL_NAME,
      major: PROTOCOL_MAJOR,
      minor: PROTOCOL_MINOR,
      schemaDigest: HOST_RPC_CONTRACTS["user.initialize"].schemaDigest,
      requestId: "request-user-init",
      payload: {
        ok: true,
        result: { version: 0, replayed: false },
      },
    });
  });

  it("classifies schema-valid envelopes with invalid typed payloads before mutation", async () => {
    const storage = new FakeTransactionalStorage();
    const initialization = {
      ...sessionInitialization(),
      runtimeRevisionDigest: "not-a-digest",
    };
    const route = routedCellContext(
      storage,
      "SESSION_CELL",
      sessionCellName(initialization.tenantId, initialization.sessionId),
    );
    const cell = new SessionCell(route.state, route.environment, () => 200);

    const response = await cell.initializeSession(
      hostRpcRequest("session.initialize", initialization),
    );

    expect(response.payload).toEqual({
      ok: false,
      error: {
        code: "INVALID_ARGUMENT",
        message: "The RPC request is invalid.",
      },
    });
    expect(storage.values.size).toBe(0);
  });

  it("rejects a second physical cell routed to the same logical aggregate identity", async () => {
    const expectedPhysicalId = {
      equals: (other: unknown) => other === expectedPhysicalId,
      toString: () => "physical-user-cell-expected",
    };
    const misroutedPhysicalId = {
      equals: (other: unknown) => other === misroutedPhysicalId,
      toString: () => "physical-user-cell-misrouted",
    };
    const logicalName = userCellName("tenant-1", "user-1");
    const namespace = {
      idFromName: (name: string) => {
        if (name !== logicalName) {
          throw new Error("unexpected logical cell name");
        }
        return expectedPhysicalId;
      },
    };
    const environment = { USER_CELL: namespace };
    const authoritativeStorage = new FakeTransactionalStorage();
    const authoritative = new UserCell({
      id: expectedPhysicalId,
      storage: authoritativeStorage,
    } as never, environment);
    await expect(hostRpcResult(
      "user.initialize",
      userInitialization(),
      (request) => authoritative.initializeUser(request),
    )).resolves.toMatchObject({ replayed: false });

    const misroutedStorage = new FakeTransactionalStorage();
    const misrouted = new UserCell({
      id: misroutedPhysicalId,
      storage: misroutedStorage,
    } as never, environment);
    await expect(hostRpcResult(
      "user.initialize",
      userInitialization(),
      (request) => misrouted.initializeUser(request),
    )).rejects.toMatchObject({ code: "CELL_ID_MISMATCH" });
    expect(misroutedStorage.values.size).toBe(0);
  });

  it("routes Session commands only through the Session aggregate", async () => {
    const storage = new FakeTransactionalStorage();
    const route = routedCellContext(
      storage,
      "SESSION_CELL",
      sessionCellName("tenant-1", "session-1"),
    );
    const cell = new SessionCell(route.state, route.environment, () => 200);
    await hostRpcResult(
      "session.initialize",
      sessionInitialization(),
      (request) => cell.initializeSession(request),
    );
    const command = await enqueueSessionCommand();

    const committed = await hostRpcResult(
      "session.execute",
      command,
      (request) => cell.executeSessionCommand(request),
    );
    const replayed = await hostRpcResult(
      "session.execute",
      command,
      (request) => cell.executeSessionCommand(request),
    );
    expect(committed).toMatchObject({ version: 1, replayed: false });
    expect(replayed).toMatchObject({ version: 1, replayed: true });
    expect(replayed.outcome).toEqual(committed.outcome);
    // anchor + manifest + one state chunk + genesis checkpoint and input blobs
    expect(storage.values.size).toBe(5);
    const snapshot = await hostRpcResult(
      "session.read",
      { authority: sessionAuthority(), now: 200 },
      (request) => cell.readSession(request),
    );
    expect(snapshot).toMatchObject({
      tenantId: "tenant-1",
      sessionId: "session-1",
      authorizationGeneration: 6,
      eventSequence: 1,
      activeTurn: { turnId: "turn-1" },
      queuedTurns: [],
    });
    expect("load" in cell || "save" in cell || "patch" in cell).toBe(false);
  });

  it("hydrates an externalized checkpoint through session.read-blob under session.read authority", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = sessionCell(storage);
    await hostRpcResult(
      "session.initialize",
      sessionInitialization(),
      (request) => cell.initializeSession(request),
    );
    await hostRpcResult(
      "session.execute",
      await enqueueSessionCommand(),
      (request) => cell.executeSessionCommand(request),
    );
    const snapshot = await hostRpcResult(
      "session.read",
      { authority: sessionAuthority(), now: 200 },
      (request) => cell.readSession(request),
    );
    const checkpoint = snapshot.activeTurn?.checkpoint;
    if (checkpoint === undefined) {
      throw new Error("expected an active turn with an externalized checkpoint");
    }
    // session.read carries only the reference; the bytes come from read-blob and
    // re-digest to the reference the state holds.
    expect("payloadBytes" in checkpoint).toBe(false);
    const read = await hostRpcResult(
      "session.read-blob",
      { authority: sessionAuthority(), now: 200, digest: checkpoint.payloadDigest },
      (request) => cell.readSessionBlob(request),
    );
    expect(read).not.toBeNull();
    expect(read?.digest).toBe(checkpoint.payloadDigest);
    expect(read?.encodedBytes).toBe(checkpoint.payloadSize);
    expect(read?.bytes).toBeInstanceOf(Uint8Array);
    expect(read?.bytes.byteLength).toBe(checkpoint.payloadSize);
    expect(await digestBytes(read!.bytes)).toBe(checkpoint.payloadDigest);

    // A digest the state does not reference hydrates to null, never to another blob.
    const unreferenced = await hostRpcResult(
      "session.read-blob",
      { authority: sessionAuthority(), now: 200, digest: await digestBytes(new Uint8Array([1, 2, 3])) },
      (request) => cell.readSessionBlob(request),
    );
    expect(unreferenced).toBeNull();

    // The same authority rules as session.read apply: a stale generation is refused
    // before any blob is looked up.
    const stale = await cell.readSessionBlob(hostRpcRequest(
      "session.read-blob",
      { authority: sessionAuthority({ currentAuthorizationGeneration: 7 }), now: 200, digest: checkpoint.payloadDigest },
    ));
    expect(stale.payload).toMatchObject({ ok: false, error: { code: "STALE_GENERATION" } });
    // And a malformed digest is an invalid request, not a lookup.
    const malformed = await cell.readSessionBlob(hostRpcRequest(
      "session.read-blob",
      { authority: sessionAuthority(), now: 200, digest: "sha256:nope" },
    ));
    expect(malformed.payload).toMatchObject({ ok: false, error: { code: "INVALID_ARGUMENT" } });
  });

  it("gates turn admission on the trusted host clock, not the command's embedded time", async () => {
    // The command carries transactionTime 100 and leaseExpiresAt 1000 (see
    // enqueueSessionCommand). A queued or delayed command whose lease has since
    // expired must be rejected against the host's trusted clock even though the
    // command's own timestamp still predates expiry.
    const initialize = async (cell: SessionCell) =>
      hostRpcResult("session.initialize", sessionInitialization(), (request) =>
        cell.initializeSession(request));

    const expiredStorage = new FakeTransactionalStorage();
    const expiredRoute = routedCellContext(
      expiredStorage,
      "SESSION_CELL",
      sessionCellName("tenant-1", "session-1"),
    );
    const expiredCell = new SessionCell(expiredRoute.state, expiredRoute.environment, () => 5000);
    await initialize(expiredCell);
    await expect(hostRpcResult(
      "session.execute",
      await enqueueSessionCommand(),
      (request) => expiredCell.executeSessionCommand(request),
    )).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });

    // Control: with the host clock before the lease, the identical command admits.
    const liveStorage = new FakeTransactionalStorage();
    const liveRoute = routedCellContext(
      liveStorage,
      "SESSION_CELL",
      sessionCellName("tenant-1", "session-1"),
    );
    const liveCell = new SessionCell(liveRoute.state, liveRoute.environment, () => 100);
    await initialize(liveCell);
    await expect(hostRpcResult(
      "session.execute",
      await enqueueSessionCommand(),
      (request) => liveCell.executeSessionCommand(request),
    )).resolves.toMatchObject({ version: 1, replayed: false });
  });

  it("migrates a persisted schema-v1 Session to the current journal schema before use", async () => {
    const storage = new FakeTransactionalStorage();
    const initialization = sessionInitialization();
    const logicalName = sessionCellName("tenant-1", "session-1");
    const route = routedCellContext(storage, "SESSION_CELL", logicalName);
    const legacyCommand = structuredClone(
      await enqueueSessionCommand(),
    ) as SessionCommand & { publicAdmission?: unknown };
    delete legacyCommand.publicAdmission;
    if (legacyCommand.kind !== "enqueue_turn") throw new Error("enqueue fixture required");
    const committedLegacy = await applySessionCommand(
      createSessionState(initialization),
      legacyCommand,
    );
    // A real schema-v1 record kept both input and checkpoint payloads inline,
    // with no checkpoint chain digest or separately stored payload blobs.
    const legacyState = inlineLegacyCheckpoints(committedLegacy.state, committedLegacy.blobs);
    const legacyTurn = legacyState.activeTurn as Record<string, unknown>;
    legacyTurn.input = structuredClone(legacyCommand.input);
    delete legacyTurn.inputRef;
    legacyState.schemaVersion = 1;
    delete legacyState.publicEventSequence;
    delete legacyState.publicEvents;
    delete legacyState.turnAdmissionReceipts;
    const initializationDigest = await digestStructuredValue(
      "circulusd.state-app.session-initialization",
      1,
      initialization,
    );
    const legacyRecords = new ChunkedAggregateStorage<Record<string, unknown>>(
      "session",
      () => undefined,
      route.route,
    );
    await storage.transaction(async (transaction) => {
      await legacyRecords.write(
        transaction,
        legacyRecords.buildInitialRecord(
          initializationDigest,
          legacyState,
          logicalName,
        ),
      );
    });
    const legacyRevision = storage.revision;

    const cell = new SessionCell(route.state, route.environment, () => 200);
    await expect(hostRpcResult(
      "session.initialize",
      initialization,
      (request) => cell.initializeSession(request),
    )).resolves.toEqual({ version: 1, replayed: true });
    expect(storage.revision).toBe(legacyRevision + 1);

    const migrated = await hostRpcResult(
      "session.read",
      { authority: sessionAuthority(), now: 200 },
      (request) => cell.readSession(request),
    );
    expect(migrated).toMatchObject({
      schemaVersion: 7,
      eventSequence: 1,
      activeTurn: {
        turnId: "turn-1",
        input: legacyCommand.input,
        inputDigest: legacyCommand.inputDigest,
        checkpoint: legacyCommand.genesisCheckpoint,
      },
      publicEventSequence: 0,
      publicEvents: [],
      turnAdmissionReceipts: [],
    });
    expect(migrated.activeTurn).not.toHaveProperty("inputRef");
    expect(migrated.activeTurn).not.toHaveProperty("checkpointChainDigest");
    expect(migrated.activeTurn?.checkpoint).not.toHaveProperty("payloadSize");
    const inlineCheckpoint = migrated.activeTurn!.checkpoint;
    if (!("payloadBytes" in inlineCheckpoint)) throw new Error("legacy inline checkpoint required");
    expect(await digestBytes(inlineCheckpoint.payloadBytes)).toBe(legacyCommand.genesisCheckpoint.payloadDigest);
    const migratedRevision = storage.revision;
    await expect(readSessionPublicEvents(cell, {
      authority: sessionAuthority(),
      now: 200,
      afterSequence: 0,
      limit: 16,
    })).resolves.toMatchObject({
      snapshot: { lastEventSequence: 0 },
      events: [],
    });
    expect(storage.revision).toBe(migratedRevision);

    const legacyReplay = await hostRpcResult(
      "session.execute",
      legacyCommand,
      (request) => cell.executeSessionCommand(request),
    );
    expect(legacyReplay).toMatchObject({ version: 1, replayed: true, outcome: committedLegacy.outcome });
    expect(storage.revision).toBe(migratedRevision);
    await expect(hostRpcResult(
      "session.execute",
      await enqueueSessionCommand({
        commandId: "enqueue-after-v1-migration",
        expectedEventSequence: 1,
        turnId: "turn-after-v1-migration",
        idempotencyKeyDigest: digest("c"),
        requestDigest: digest("d"),
      }),
      (request) => cell.executeSessionCommand(request),
    )).resolves.toMatchObject({ version: 2, replayed: false });

    // The first engine boundary derives the predecessor from the retained inline
    // wire checkpoint, then writes the new external checkpoint normally.
    const boundary: SessionCommand = {
      kind: "commit_engine_step", commandId: "checkpoint-after-v1-migration",
      expectedEventSequence: 2, turnId: "turn-1", transactionTime: 200,
      fence: { turnLeaseGeneration: 10, placementGeneration: 4, sandboxGeneration: 5, authorizationGeneration: 6 },
      consumedSettlementEffectId: null, effectIdentity: null,
      step: {
        kind: "checkpoint",
        checkpoint: {
          ...legacyCommand.genesisCheckpoint, kind: "engine", checkpointSequence: 1,
          predecessorDigest: await checkpointDigest(legacyCommand.genesisCheckpoint),
        },
      },
    };
    const boundaryResult = await hostRpcResult(
      "session.execute", boundary, (request) => cell.executeSessionCommand(request),
    );
    expect(boundaryResult).toMatchObject({ version: 3, replayed: false });
    const boundaryRevision = storage.revision;
    await expect(hostRpcResult(
      "session.execute", boundary, (request) => cell.executeSessionCommand(request),
    )).resolves.toEqual({ ...boundaryResult, replayed: true });
    expect(storage.revision).toBe(boundaryRevision);
  });

  it("keeps the externalized blobs of a persisted schema-v6 Session through its migration", async () => {
    const storage = new FakeTransactionalStorage();
    const initialization = sessionInitialization();
    const logicalName = sessionCellName("tenant-1", "session-1");
    const route = routedCellContext(storage, "SESSION_CELL", logicalName);
    const command = await enqueueSessionCommand();
    if (command.kind !== "enqueue_turn") throw new Error("enqueue fixture required");
    const committed = await applySessionCommand(createSessionState(initialization), command);
    // Schema v6 already stored the input and checkpoint payloads as blobs.
    const legacyState = { ...structuredClone(committed.state), schemaVersion: 6 };
    const referenced = committed.referencedBlobs ?? [];
    expect(referenced).toHaveLength(2);
    const initializationDigest = await digestStructuredValue(
      "circulusd.state-app.session-initialization",
      1,
      initialization,
    );
    const legacyRecords = new ChunkedAggregateStorage<Record<string, unknown>>(
      "session",
      () => undefined,
      route.route,
    );
    await storage.transaction(async (transaction) => {
      await legacyRecords.write(
        transaction,
        legacyRecords.buildInitialRecord(initializationDigest, legacyState, logicalName),
        undefined,
        committed.blobs,
        referenced,
      );
    });
    const legacyRevision = storage.revision;

    // A migration that omits its blob set fails closed instead of deleting blobs.
    const omitting = new ChunkedAggregateStorage<Record<string, unknown>>(
      "session",
      () => undefined,
      route.route,
      (state) => ({ state: { ...(state as Record<string, unknown>), schemaVersion: 7 }, migrated: true }),
    );
    await expect(storage.transaction((transaction) => omitting.read(transaction)))
      .rejects.toMatchObject({ code: "CORRUPT_STATE" });
    expect(storage.revision).toBe(legacyRevision);

    const cell = new SessionCell(route.state, route.environment, () => 200);
    await expect(hostRpcResult(
      "session.read",
      { authority: sessionAuthority(), now: 200 },
      (request) => cell.readSession(request),
    )).resolves.toMatchObject({ schemaVersion: 7, eventSequence: 1 });
    expect(storage.revision).toBe(legacyRevision + 1);
    for (const blobDigest of referenced) {
      const read = await hostRpcResult<{ readonly bytes: Uint8Array } | null>(
        "session.read-blob",
        { authority: sessionAuthority(), now: 200, digest: blobDigest },
        (request) => cell.readSessionBlob(request),
      );
      expect(read).not.toBeNull();
      expect(await digestBytes(read!.bytes)).toBe(blobDigest);
    }

    // The next engine boundary still finds every blob the migrated state carries.
    await expect(hostRpcResult(
      "session.execute",
      {
        kind: "commit_engine_step", commandId: "checkpoint-after-v6-migration",
        expectedEventSequence: 1, turnId: "turn-1", transactionTime: 200,
        fence: { turnLeaseGeneration: 10, placementGeneration: 4, sandboxGeneration: 5, authorizationGeneration: 6 },
        consumedSettlementEffectId: null, effectIdentity: null,
        step: {
          kind: "checkpoint",
          checkpoint: {
            ...command.genesisCheckpoint, kind: "engine", checkpointSequence: 1,
            predecessorDigest: await checkpointDigest(command.genesisCheckpoint),
          },
        },
      } satisfies SessionCommand,
      (request) => cell.executeSessionCommand(request),
    )).resolves.toMatchObject({ version: 2, replayed: false });
  });

  it("fails closed when a Session read authority is forged, expired, or stale", async () => {
    const storage = new FakeTransactionalStorage();
    const route = routedCellContext(
      storage,
      "SESSION_CELL",
      sessionCellName("tenant-1", "session-1"),
    );
    const cell = new SessionCell(route.state, route.environment, () => 200);
    await hostRpcResult(
      "session.initialize",
      sessionInitialization(),
      (request) => cell.initializeSession(request),
    );

    const invalidAuthorities = [
      sessionAuthority({ tenantId: "tenant-2" }),
      sessionAuthority({ subjectId: "session-2" }),
      sessionAuthority({ expiresAt: 200 }),
      sessionAuthority({
        authorizationGeneration: 5,
        currentAuthorizationGeneration: 5,
      }),
    ];
    for (const authority of invalidAuthorities) {
      await expect(hostRpcResult(
        "session.read",
        { authority, now: 200 },
        (request) => cell.readSession(request),
      )).rejects.toMatchObject({
        code: expect.stringMatching(/^(?:PERMISSION_DENIED|STALE_GENERATION)$/),
      });
    }
  });

  it("refuses Session state, blob, and event reads by another user of the same tenant", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = sessionCell(storage);
    await hostRpcResult(
      "session.initialize",
      sessionInitialization(),
      (request) => cell.initializeSession(request),
    );
    await hostRpcResult(
      "session.execute",
      await enqueueSessionCommand(),
      (request) => cell.executeSessionCommand(request),
    );

    const owner = sessionAuthority();
    const snapshot = await hostRpcResult(
      "session.read",
      { authority: owner, now: 200 },
      (request) => cell.readSession(request),
    );
    const checkpoint = snapshot.activeTurn?.checkpoint;
    if (checkpoint === undefined || "payloadBytes" in checkpoint) {
      throw new Error("expected an active turn with an externalized checkpoint");
    }
    const digest = checkpoint.payloadDigest;
    await expect(hostRpcResult(
      "session.read-blob",
      { authority: owner, now: 200, digest },
      (request) => cell.readSessionBlob(request),
    )).resolves.toMatchObject({ digest });
    const ownerEvents = await readSessionPublicEvents(cell, {
      authority: owner, now: 200, afterSequence: 0, limit: 16,
    });
    expect(ownerEvents.events.length).toBeGreaterThan(0);

    // Same tenant, Session subject, permission and generation; only the user differs.
    const other = sessionAuthority({ actorUserId: "user-2" });
    await expect(hostRpcResult(
      "session.read",
      { authority: other, now: 200 },
      (request) => cell.readSession(request),
    )).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
    await expect(hostRpcResult(
      "session.read-blob",
      { authority: other, now: 200, digest },
      (request) => cell.readSessionBlob(request),
    )).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
    await expect(readSessionPublicEvents(cell, {
      authority: other, now: 200, afterSequence: 0, limit: 16,
    })).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
  });

  it("commits active and queued public admissions with a bounded gap-free cursor", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = sessionCell(storage);
    await hostRpcResult(
      "session.initialize",
      sessionInitialization(),
      (request) => cell.initializeSession(request),
    );

    const first = await hostRpcResult(
      "session.execute",
      await enqueueSessionCommand(),
      (request) => cell.executeSessionCommand(request),
    );
    expect(first.outcome).toMatchObject({
      kind: "turn_enqueued",
      turnId: "turn-1",
      activated: true,
    });

    await hostRpcResult(
      "session.execute",
      {
        kind: "rotate_generations",
        commandId: "rotate-between-public-turns",
        expectedEventSequence: 1,
        nextPlacementGeneration: 4,
        nextSandboxGeneration: 5,
        nextAuthorizationGeneration: 7,
        nextEmergencyOverlayDigest: digest("3"),
      },
      (request) => cell.executeSessionCommand(request),
    );
    const second = await hostRpcResult(
      "session.execute",
      await enqueueSessionCommand({
        commandId: "enqueue-2",
        expectedEventSequence: 2,
        transactionTime: 110,
        turnId: "turn-2",
        idempotencyKeyDigest: digest("c"),
        requestDigest: digest("d"),
        authorizationGeneration: 7,
        turnLeaseGeneration: 11,
      }),
      (request) => cell.executeSessionCommand(request),
    );
    expect(second.outcome).toMatchObject({
      kind: "turn_enqueued",
      turnId: "turn-2",
      activated: false,
    });

    const authority = sessionAuthority({
      authorizationGeneration: 7,
      currentAuthorizationGeneration: 7,
    });
    const firstPage = await readSessionPublicEvents(cell, {
      authority,
      now: 200,
      afterSequence: 0,
      limit: 1,
    });
    expect(firstPage).toEqual({
      snapshot: {
        sessionId: "session-1",
        activeTurnId: "turn-1",
        turnStatus: "active",
        lastEventSequence: 2,
      },
      events: [
        {
          sequence: 1,
          type: "turn.accepted",
          turnId: "turn-1",
          turnSequence: 0,
          status: "active",
        },
      ],
    });
    await expect(readSessionPublicEvents(cell, {
      authority,
      now: 200,
      afterSequence: 1,
      limit: 1,
    })).resolves.toMatchObject({
      events: [
        {
          sequence: 2,
          turnId: "turn-2",
          turnSequence: 1,
          status: "queued",
        },
      ],
    });
    await expect(readSessionPublicEvents(cell, {
      authority,
      now: 200,
      afterSequence: 0,
      limit: 257,
    })).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
  });

  it("atomically journals a fenced terminal transition and replays its receipt without duplicates", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = sessionCell(storage);
    await hostRpcResult(
      "session.initialize",
      sessionInitialization(),
      (request) => cell.initializeSession(request),
    );
    await hostRpcResult(
      "session.execute",
      await enqueueSessionCommand(),
      (request) => cell.executeSessionCommand(request),
    );
    const committedRevision = storage.revision;
    const abortCommand = {
      kind: "request_abort" as const,
      commandId: "abort-public-turn",
      expectedEventSequence: 1,
      turnId: "turn-1",
      fence: {
        turnLeaseGeneration: 10,
        placementGeneration: 4,
        sandboxGeneration: 5,
        authorizationGeneration: 6,
      },
      transactionTime: 200,
      reason: "user requested abort",
    };

    await expect(hostRpcResult(
      "session.execute",
      {
        ...abortCommand,
        commandId: "abort-with-stale-placement",
        fence: { ...abortCommand.fence, placementGeneration: 3 },
      },
      (request) => cell.executeSessionCommand(request),
    )).rejects.toMatchObject({ code: "STALE_GENERATION" });
    expect(storage.revision).toBe(committedRevision);
    await expect(readSessionPublicEvents(cell, {
      authority: sessionAuthority(),
      now: 200,
      afterSequence: 0,
      limit: 16,
    })).resolves.toMatchObject({
      snapshot: { lastEventSequence: 1 },
      events: [{ sequence: 1, type: "turn.accepted" }],
    });

    const committed = await hostRpcResult(
      "session.execute",
      abortCommand,
      (request) => cell.executeSessionCommand(request),
    );
    expect(committed).toMatchObject({ version: 2, replayed: false });
    expect(storage.revision).toBe(committedRevision + 1);
    await expect(hostRpcResult(
      "session.read",
      { authority: sessionAuthority(), now: 200 },
      (request) => cell.readSession(request),
    )).resolves.toMatchObject({
      eventSequence: 2,
      publicEventSequence: 2,
      activeTurn: null,
      terminalTurns: [{ turnId: "turn-1", status: "aborted" }],
      publicEvents: [
        { sequence: 1, type: "turn.accepted", turnId: "turn-1" },
        { sequence: 2, type: "turn.aborted", turnId: "turn-1" },
      ],
    });

    const terminalRevision = storage.revision;
    const replayed = await hostRpcResult(
      "session.execute",
      abortCommand,
      (request) => cell.executeSessionCommand(request),
    );
    expect(replayed).toMatchObject({ version: 2, replayed: true });
    expect(storage.revision).toBe(terminalRevision);
    await expect(readSessionPublicEvents(cell, {
      authority: sessionAuthority(),
      now: 200,
      afterSequence: 1,
      limit: 1,
    })).resolves.toMatchObject({
      snapshot: { lastEventSequence: 2 },
      events: [{ sequence: 2, type: "turn.aborted", turnId: "turn-1" }],
    });
  });

  it("checks current authorization before public admission receipt replay and event reads", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = sessionCell(storage);
    await hostRpcResult(
      "session.initialize",
      sessionInitialization(),
      (request) => cell.initializeSession(request),
    );
    const admitted = await enqueueSessionCommand();
    await hostRpcResult(
      "session.execute",
      admitted,
      (request) => cell.executeSessionCommand(request),
    );
    await hostRpcResult(
      "session.execute",
      {
        kind: "rotate_generations",
        commandId: "rotate-public-authorization",
        expectedEventSequence: 1,
        nextPlacementGeneration: 4,
        nextSandboxGeneration: 5,
        nextAuthorizationGeneration: 7,
        nextEmergencyOverlayDigest: digest("3"),
      },
      (request) => cell.executeSessionCommand(request),
    );

    await expect(hostRpcResult(
      "session.execute",
      admitted,
      (request) => cell.executeSessionCommand(request),
    )).rejects.toMatchObject({ code: "STALE_GENERATION" });
    await expect(readSessionPublicEvents(cell, {
      authority: sessionAuthority(),
      now: 200,
      afterSequence: 0,
      limit: 16,
    })).rejects.toMatchObject({ code: "STALE_GENERATION" });

    const reauthorized = await enqueueSessionCommand({
      commandId: "enqueue-after-reauthorization",
      expectedEventSequence: 2,
      turnId: "turn-replayed-proposal",
      authorizationGeneration: 7,
    });
    const replayed = await hostRpcResult(
      "session.execute",
      reauthorized,
      (request) => cell.executeSessionCommand(request),
    );
    expect(replayed).toMatchObject({
      version: 2,
      replayed: true,
      outcome: { kind: "turn_enqueued", turnId: "turn-1", activated: true },
    });
    await expect(readSessionPublicEvents(cell, {
      authority: sessionAuthority({
        authorizationGeneration: 7,
        currentAuthorizationGeneration: 7,
      }),
      now: 200,
      afterSequence: 0,
      limit: 16,
    })).resolves.toMatchObject({
      snapshot: { lastEventSequence: 1 },
      events: [{ sequence: 1, turnId: "turn-1" }],
    });
  });

  it("converges concurrent semantic duplicates on one public turn and event", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = sessionCell(storage);
    await hostRpcResult(
      "session.initialize",
      sessionInitialization(),
      (request) => cell.initializeSession(request),
    );
    const first = await enqueueSessionCommand({
      commandId: "enqueue-concurrent-a",
      turnId: "turn-concurrent-a",
    });
    const duplicate = await enqueueSessionCommand({
      commandId: "enqueue-concurrent-b",
      turnId: "turn-concurrent-b",
    });

    const results = await Promise.all([
      hostRpcResult(
        "session.execute",
        first,
        (request) => cell.executeSessionCommand(request),
      ),
      hostRpcResult(
        "session.execute",
        duplicate,
        (request) => cell.executeSessionCommand(request),
      ),
    ]);
    expect(results.map((result) => result.replayed).sort()).toEqual([false, true]);
    expect(results[0]?.outcome).toEqual(results[1]?.outcome);

    const replay = await readSessionPublicEvents(cell, {
      authority: sessionAuthority(),
      now: 200,
      afterSequence: 0,
      limit: 16,
    });
    expect(replay.events).toHaveLength(1);
    const firstOutcome = results.at(0)?.outcome;
    expect(firstOutcome?.kind).toBe("turn_enqueued");
    expect(replay.events[0]?.turnId).toBe(
      firstOutcome?.kind === "turn_enqueued" ? firstOutcome.turnId : null,
    );
    expect(replay.snapshot.lastEventSequence).toBe(1);
  });

  it("lets one concurrent idempotency conflict win without a partial public event", async () => {
    const storage = new FakeTransactionalStorage();
    const cell = sessionCell(storage);
    await hostRpcResult(
      "session.initialize",
      sessionInitialization(),
      (request) => cell.initializeSession(request),
    );
    const enqueueA = await enqueueSessionCommand({
      commandId: "enqueue-conflict-a",
      turnId: "turn-conflict-a",
      message: "request-a",
      requestDigest: digest("b"),
    });
    const enqueueB = await enqueueSessionCommand({
      commandId: "enqueue-conflict-b",
      turnId: "turn-conflict-b",
      message: "request-b",
      requestDigest: digest("b"),
    });
    const contenders = await Promise.allSettled([
      hostRpcResult(
        "session.execute",
        enqueueA,
        (request) => cell.executeSessionCommand(request),
      ),
      hostRpcResult(
        "session.execute",
        enqueueB,
        (request) => cell.executeSessionCommand(request),
      ),
    ]);
    expect(contenders.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    expect(contenders.find((result) => result.status === "rejected")).toMatchObject({
      status: "rejected",
      reason: expect.objectContaining({ code: "IDEMPOTENCY_CONFLICT" }),
    });

    const winner = contenders.find((result) => result.status === "fulfilled");
    const winnerTurnId =
      winner?.status === "fulfilled" && winner.value.outcome.kind === "turn_enqueued"
        ? winner.value.outcome.turnId
        : null;
    expect(winnerTurnId).not.toBeNull();
    await expect(hostRpcResult(
      "session.execute",
      await enqueueSessionCommand({
        commandId: "enqueue-conflict-request-digest",
        expectedEventSequence: 1,
        turnId: "turn-conflict-request-digest",
        message: winnerTurnId === "turn-conflict-a" ? "request-a" : "request-b",
        requestDigest: digest("c"),
      }),
      (request) => cell.executeSessionCommand(request),
    )).rejects.toMatchObject({ code: "IDEMPOTENCY_CONFLICT" });

    const replay = await readSessionPublicEvents(cell, {
      authority: sessionAuthority(),
      now: 200,
      afterSequence: 0,
      limit: 16,
    });
    expect(replay.snapshot.lastEventSequence).toBe(1);
    expect(replay.events).toHaveLength(1);
  });

  it("routes Workspace commands and only exposes its authorized invocation lookup", async () => {
    const storage = new FakeTransactionalStorage();
    const route = routedCellContext(
      storage,
      "WORKSPACE_CELL",
      workspaceCellName("tenant-1", "workspace-1"),
    );
    const cell = new WorkspaceCell(route.state, route.environment, () => 100);
    await hostRpcResult(
      "workspace.initialize",
      workspaceInitialization(),
      (request) => cell.initializeWorkspace(request),
    );
    const command = {
      ...acquireWorkspaceCommand(),
      authority: {
        ...workspaceAuthority(),
        effectService: "executor",
      },
    } as unknown as WorkspaceCommand;
    const revisionBeforeRejectedService = storage.revision;
    await expect(hostRpcResult(
      "workspace.execute",
      {
        ...command,
        authority: {
          ...command.authority,
          effectService: "unknown",
        },
      } as unknown as WorkspaceCommand,
      (request) => cell.executeWorkspaceCommand(request),
    )).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    expect(storage.revision).toBe(revisionBeforeRejectedService);

    const committed = await hostRpcResult(
      "workspace.execute",
      command,
      (request) => cell.executeWorkspaceCommand(request),
    );
    const replayed = await hostRpcResult(
      "workspace.execute",
      command,
      (request) => cell.executeWorkspaceCommand(request),
    );
    expect(committed).toMatchObject({ version: 1, replayed: false });
    expect(replayed).toMatchObject({ version: 1, replayed: true });
    expect(committed.outcome.kind).toBe("write_lease_acquired");
    await expect(hostRpcResult(
      "workspace.lookup-invocation",
      {
        invocationId: "invocation-workspace-1",
        requestDigest: digest("6"),
        authority: {
          ...workspaceAuthority({ purpose: "settlement" }),
          effectService: "executor",
        },
        now: 101,
      },
      (request) => cell.lookupWorkspaceInvocation(request),
    )).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
    await expect(hostRpcResult(
      "workspace.lookup-invocation",
      {
        invocationId: "invocation-workspace-1",
        requestDigest: digest("6"),
        authority: workspaceAuthority({ purpose: "settlement" }),
        now: 101,
      },
      (request) => cell.lookupWorkspaceInvocation(request),
    )).resolves.toBeNull();
    expect("readWorkspace" in cell).toBe(false);
  });

  it("serializes concurrent Workspace lease acquisition through one durable state", async () => {
    const storage = new FakeTransactionalStorage();
    const route = routedCellContext(
      storage,
      "WORKSPACE_CELL",
      workspaceCellName("tenant-1", "workspace-1"),
    );
    const cell = new WorkspaceCell(route.state, route.environment, () => 100);
    await hostRpcResult(
      "workspace.initialize",
      workspaceInitialization(),
      (request) => cell.initializeWorkspace(request),
    );
    const commands = [
      acquireWorkspaceCommand(),
      {
        ...acquireWorkspaceCommand(),
        authority: workspaceAuthority({
          sessionId: "session-workspace-2",
          turnId: "turn-workspace-2",
          effectId: "effect-workspace-2",
          invocationId: "invocation-workspace-2",
          requestDigest: digest("7"),
          sandboxId: "sandbox-workspace-2",
        }),
        requestedLeaseId: "lease-workspace-2",
        sandboxId: "sandbox-workspace-2",
      },
    ] satisfies readonly WorkspaceCommand[];

    const contenders = await Promise.allSettled(
      commands.map((command) =>
        hostRpcResult(
          "workspace.execute",
          command,
          (request) => cell.executeWorkspaceCommand(request),
        ),
      ),
    );
    expect(contenders.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    expect(contenders.find((result) => result.status === "rejected")).toMatchObject({
      status: "rejected",
      reason: expect.objectContaining({ code: "CONFLICT" }),
    });
    expect(storage.revision).toBe(2);

    const winnerIndex = contenders.findIndex((result) => result.status === "fulfilled");
    const revisionAfterWinner = storage.revision;
    await expect(hostRpcResult(
      "workspace.execute",
      commands[winnerIndex],
      (request) => cell.executeWorkspaceCommand(request),
    )).resolves.toMatchObject({ replayed: true });
    expect(storage.revision).toBe(revisionAfterWinner);
  });

  it("gates Workspace lease acquisition on the trusted host clock, not the command's now", async () => {
    // acquireWorkspaceCommand carries now 100 and an authority whose turn lease
    // expires at 10_000. A delayed command whose lease has since expired must be
    // rejected against the host's trusted clock even though command.now predates it.
    const initialize = async (cell: WorkspaceCell) =>
      hostRpcResult("workspace.initialize", workspaceInitialization(), (request) =>
        cell.initializeWorkspace(request));

    const expiredStorage = new FakeTransactionalStorage();
    const expiredRoute = routedCellContext(
      expiredStorage,
      "WORKSPACE_CELL",
      workspaceCellName("tenant-1", "workspace-1"),
    );
    const expiredCell = new WorkspaceCell(expiredRoute.state, expiredRoute.environment, () => 20_000);
    await initialize(expiredCell);
    await expect(hostRpcResult(
      "workspace.execute",
      acquireWorkspaceCommand(),
      (request) => expiredCell.executeWorkspaceCommand(request),
    )).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });

    // Control: with the host clock inside the lease window, the identical command acquires.
    const liveStorage = new FakeTransactionalStorage();
    const liveRoute = routedCellContext(
      liveStorage,
      "WORKSPACE_CELL",
      workspaceCellName("tenant-1", "workspace-1"),
    );
    const liveCell = new WorkspaceCell(liveRoute.state, liveRoute.environment, () => 100);
    await initialize(liveCell);
    const acquired = await hostRpcResult(
      "workspace.execute",
      acquireWorkspaceCommand(),
      (request) => liveCell.executeWorkspaceCommand(request),
    );
    expect(acquired.outcome.kind).toBe("write_lease_acquired");
  });

  it("routes ExtensionState commands through its authorized read model", async () => {
    const storage = new FakeTransactionalStorage();
    const initialization = extensionInitialization();
    const route = routedCellContext(
      storage,
      "EXTENSION_STATE_CELL",
      extensionStateCellName(initialization),
    );
    const cell = new ExtensionStateCell(route.state, route.environment, () => 100);
    await hostRpcResult(
      "extension-state.initialize",
      initialization,
      (request) => cell.initializeExtensionState(request),
    );
    const command: ExtensionStateCommand = {
      kind: "replace_extension_state",
      commandId: "extension-replace-1",
      expectedRevision: 0,
      now: 10,
      authority: extensionAuthority(["extension-state.write"]),
      value: { outputFormat: "svg" },
    };

    await expect(hostRpcResult(
      "extension-state.execute",
      command,
      (request) => cell.executeExtensionStateCommand(request),
    )).resolves.toMatchObject({
      version: 1,
      replayed: false,
      outcome: { kind: "extension_state_replaced", revision: 1 },
    });
    const snapshot = await hostRpcResult(
      "extension-state.read",
      { authority: extensionAuthority(["extension-state.read"]), now: 11 },
      (request) => cell.readExtensionState(request),
    );
    expect(snapshot.value).toEqual({ outputFormat: "svg" });
    await expect(
      hostRpcResult(
        "extension-state.read",
        { authority: extensionAuthority([]), now: 11 },
        (request) => cell.readExtensionState(request),
      ),
    ).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
  });

  it("routes CapabilityGeneration commands and exposes only the authorized assertion", async () => {
    const storage = new FakeTransactionalStorage();
    const initialization = generationInitialization();
    const route = routedCellContext(
      storage,
      "CAPABILITY_GENERATION_CELL",
      capabilityGenerationCellName(initialization),
    );
    const cell = new CapabilityGenerationCell(route.state, route.environment, () => 100);
    await hostRpcResult(
      "capability-generation.initialize",
      initialization,
      (request) => cell.initializeCapabilityGeneration(request),
    );
    const authority = extensionAuthority(["generation.read", "generation.rotate"]);

    await expect(hostRpcResult(
      "capability-generation.execute",
      {
        kind: "rotate_capability_generation",
        commandId: "generation-rotate-1",
        expectedRevision: 0,
        now: 10,
        authority,
        nextGeneration: 8,
        reason: "operator-rotation",
      },
      (request) => cell.executeCapabilityGenerationCommand(request),
    )).resolves.toMatchObject({
      version: 1,
      outcome: {
        kind: "capability_generation_rotated",
        generation: 8,
      },
    });
    await expect(
      hostRpcResult(
        "capability-generation.assert-current",
        { candidateGeneration: 8, authority, now: 11 },
        (request) => cell.assertCurrentCapabilityGeneration(request),
      ),
    ).resolves.toEqual({ current: true, version: 1 });
    await expect(
      hostRpcResult(
        "capability-generation.assert-current",
        { candidateGeneration: 7, authority, now: 11 },
        (request) => cell.assertCurrentCapabilityGeneration(request),
      ),
    ).rejects.toMatchObject({ code: "STALE_GENERATION" });
  });

  it("judges control authority at the cell clock, not at the caller's now", async () => {
    // Every authority below expires at 10,000; the cells' clocks read 20,000.
    // The payloads claim now = 10, which the cells used to believe.
    const expired = { code: "PERMISSION_DENIED" };

    const userStorage = new FakeTransactionalStorage();
    const userRoute = routedCellContext(userStorage, "USER_CELL", userCellName("tenant-1", "user-1"));
    const liveUser = new UserCell(userRoute.state, userRoute.environment, () => 100);
    await hostRpcResult("user.initialize", userInitialization(), (request) => liveUser.initializeUser(request));
    const lateUser = new UserCell(userRoute.state, userRoute.environment, () => 20_000);
    await expect(hostRpcResult(
      "user.execute",
      userCommand(),
      (request) => lateUser.executeUserCommand(request),
    )).rejects.toMatchObject(expired);
    await expect(hostRpcResult(
      "user.read",
      { authority: userAuthority(), now: 10 },
      (request) => lateUser.readUser(request),
    )).rejects.toMatchObject(expired);
    await expect(hostRpcResult(
      "user.read",
      { authority: userAuthority(), now: 10 },
      (request) => liveUser.readUser(request),
    )).resolves.toMatchObject({ revision: 0 });

    const extension = extensionInitialization();
    const extensionRoute = routedCellContext(
      new FakeTransactionalStorage(),
      "EXTENSION_STATE_CELL",
      extensionStateCellName(extension),
    );
    const liveExtension = new ExtensionStateCell(extensionRoute.state, extensionRoute.environment, () => 100);
    await hostRpcResult(
      "extension-state.initialize",
      extension,
      (request) => liveExtension.initializeExtensionState(request),
    );
    const lateExtension = new ExtensionStateCell(extensionRoute.state, extensionRoute.environment, () => 20_000);
    await expect(hostRpcResult(
      "extension-state.execute",
      {
        kind: "replace_extension_state",
        commandId: "extension-late-1",
        expectedRevision: 0,
        now: 10,
        authority: extensionAuthority(["extension-state.write"]),
        value: { outputFormat: "svg" },
      } satisfies ExtensionStateCommand,
      (request) => lateExtension.executeExtensionStateCommand(request),
    )).rejects.toMatchObject(expired);
    await expect(hostRpcResult(
      "extension-state.read",
      { authority: extensionAuthority(["extension-state.read"]), now: 10 },
      (request) => lateExtension.readExtensionState(request),
    )).rejects.toMatchObject(expired);

    const generation = generationInitialization();
    const generationRoute = routedCellContext(
      new FakeTransactionalStorage(),
      "CAPABILITY_GENERATION_CELL",
      capabilityGenerationCellName(generation),
    );
    const liveGeneration = new CapabilityGenerationCell(
      generationRoute.state,
      generationRoute.environment,
      () => 100,
    );
    await hostRpcResult(
      "capability-generation.initialize",
      generation,
      (request) => liveGeneration.initializeCapabilityGeneration(request),
    );
    const authority = extensionAuthority(["generation.read", "generation.rotate"]);
    const rotation = {
      kind: "rotate_capability_generation",
      commandId: "generation-late-1",
      expectedRevision: 0,
      now: 10,
      authority,
      nextGeneration: 8,
      reason: "operator-rotation",
    };
    const lateGeneration = new CapabilityGenerationCell(
      generationRoute.state,
      generationRoute.environment,
      () => 20_000,
    );
    await expect(hostRpcResult(
      "capability-generation.execute",
      rotation,
      (request) => lateGeneration.executeCapabilityGenerationCommand(request),
    )).rejects.toMatchObject(expired);
    await expect(hostRpcResult(
      "capability-generation.assert-current",
      { candidateGeneration: 7, authority, now: 10 },
      (request) => lateGeneration.assertCurrentCapabilityGeneration(request),
    )).rejects.toMatchObject(expired);
    // A live authority still rotates, whatever now the command claims.
    await expect(hostRpcResult(
      "capability-generation.execute",
      { ...rotation, now: 9_999_999 },
      (request) => liveGeneration.executeCapabilityGenerationCommand(request),
    )).resolves.toMatchObject({ outcome: { generation: 8 } });
  });

  it("routes Audit commands and reads only through the aggregate ACL", async () => {
    const storage = new FakeTransactionalStorage();
    const route = routedCellContext(
      storage,
      "AUDIT_CELL",
      auditCellName("tenant-1"),
    );
    const cell = new AuditCell(route.state, route.environment, auditClock);
    await hostRpcResult(
      "audit.initialize",
      auditInitialization(),
      (request) => cell.initializeAudit(request),
    );
    await expect(hostRpcResult(
      "audit.execute",
      {
        kind: "append_audit_event",
        commandId: "audit-append-1",
        expectedSequence: 0,
        now: 100,
        authority: auditAuthority(),
        event: auditEvent(),
      },
      (request) => cell.executeAuditCommand(request),
    )).resolves.toMatchObject({
      version: 1,
      replayed: false,
      outcome: { kind: "audit_event_appended", sequence: 1 },
    });
    const entries = auditReadEntries(await hostRpcResult(
      "audit.read",
      {
        afterSequence: 0,
        limit: 10,
        authority: auditAuthority(["audit.read"]),
        now: 101,
      },
      (request) => cell.readAuditEntries(request),
    ));
    expect(entries).toHaveLength(1);
    entries[0]!.event.metadata = { tampered: true };
    const reread = auditReadEntries(await hostRpcResult(
      "audit.read",
      {
        afterSequence: 0,
        limit: 10,
        authority: auditAuthority(["audit.read"]),
        now: 101,
      },
      (request) => cell.readAuditEntries(request),
    ));
    expect(reread[0]!.event.metadata).toEqual({ source: "host-test" });
  });

  it("bounds Audit append and paginated-read storage I/O independently of log length", async () => {
    const storage = new FakeTransactionalStorage();
    const route = routedCellContext(
      storage,
      "AUDIT_CELL",
      auditCellName("tenant-1"),
    );
    const cell = new AuditCell(route.state, route.environment, auditClock);
    await hostRpcResult(
      "audit.initialize",
      auditInitialization(),
      (request) => cell.initializeAudit(request),
    );

    const append = (expectedSequence: number) => hostRpcResult(
      "audit.execute",
      {
        kind: "append_audit_event" as const,
        commandId: `audit-bounded-${expectedSequence}`,
        expectedSequence,
        now: 100 + expectedSequence,
        authority: auditAuthority(),
        event: {
          ...auditEvent(),
          timestamp: 100 + expectedSequence,
          correlation: {
            ...auditEvent().correlation,
            invocationId: `audit-bounded-invocation-${expectedSequence}`,
          },
          metadata: { source: "host-test", padding: "x".repeat(2_048) },
        },
      },
      (request) => cell.executeAuditCommand(request),
    );
    const readOne = () => hostRpcResult(
      "audit.read",
      {
        afterSequence: 0,
        limit: 1,
        authority: auditAuthority(["audit.read"]),
        now: 1_000,
      },
      (request) => cell.readAuditEntries(request),
    );

    await append(0);
    await append(1);
    storage.resetObservedIo();
    await append(2);
    const shortAppendIo = storage.observedIoBytes();
    storage.resetObservedIo();
    await readOne();
    const shortReadIo = storage.observedIoBytes();

    for (let sequence = 3; sequence < 24; sequence += 1) {
      await append(sequence);
    }
    storage.resetObservedIo();
    await append(24);
    const longAppendIo = storage.observedIoBytes();
    storage.resetObservedIo();
    await readOne();
    const longReadIo = storage.observedIoBytes();

    expect(longAppendIo).toBeLessThanOrEqual(shortAppendIo * 2);
    expect(longReadIo).toBeLessThanOrEqual(shortReadIo * 2);
    expect(
      [...storage.values.keys()].filter((key) => key.includes(".audit.v1.entry.")),
    ).toHaveLength(25);
  });

  it("keeps Audit replay and CAS outcomes atomic across transaction retries", async () => {
    const storage = new FakeTransactionalStorage();
    const route = routedCellContext(
      storage,
      "AUDIT_CELL",
      auditCellName("tenant-1"),
    );
    const cell = new AuditCell(route.state, route.environment, auditClock);
    await hostRpcResult(
      "audit.initialize",
      auditInitialization(),
      (request) => cell.initializeAudit(request),
    );
    const command = {
      kind: "append_audit_event" as const,
      commandId: "audit-atomic-1",
      expectedSequence: 0,
      now: 100,
      authority: auditAuthority(),
      event: auditEvent(),
    };
    storage.forceRetryCount = 1;
    const duplicateResults = await Promise.all([
      hostRpcResult(
        "audit.execute",
        command,
        (request) => cell.executeAuditCommand(request),
      ),
      hostRpcResult(
        "audit.execute",
        structuredClone(command),
        (request) => cell.executeAuditCommand(request),
      ),
    ]);
    expect(duplicateResults.map((result) => result.replayed).sort()).toEqual([
      false,
      true,
    ]);
    expect(duplicateResults.every((result) => result.version === 1)).toBe(true);

    const contenders = await Promise.allSettled([
      hostRpcResult(
        "audit.execute",
        {
          ...command,
          commandId: "audit-contender-a",
          expectedSequence: 1,
          now: 101,
          event: {
            ...auditEvent(),
            timestamp: 101,
            eventType: "host.contender-a",
          },
        },
        (request) => cell.executeAuditCommand(request),
      ),
      hostRpcResult(
        "audit.execute",
        {
          ...command,
          commandId: "audit-contender-b",
          expectedSequence: 1,
          now: 101,
          event: {
            ...auditEvent(),
            timestamp: 101,
            eventType: "host.contender-b",
          },
        },
        (request) => cell.executeAuditCommand(request),
      ),
    ]);
    expect(contenders.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    expect(contenders.find((result) => result.status === "rejected")).toMatchObject({
      status: "rejected",
      reason: expect.objectContaining({ code: "CONFLICT" }),
    });

    const replay = await hostRpcResult(
      "audit.execute",
      command,
      (request) => cell.executeAuditCommand(request),
    );
    expect(replay).toMatchObject({ version: 2, replayed: true });
    const entries = auditReadEntries(await hostRpcResult(
      "audit.read",
      {
        afterSequence: 0,
        limit: 10,
        authority: auditAuthority(["audit.read"]),
        now: 102,
      },
      (request) => cell.readAuditEntries(request),
    ));
    expect(entries).toHaveLength(2);
  });

  it("fails closed when a normalized Audit chain-edge record is corrupt", async () => {
    const storage = new FakeTransactionalStorage();
    const route = routedCellContext(
      storage,
      "AUDIT_CELL",
      auditCellName("tenant-1"),
    );
    const cell = new AuditCell(route.state, route.environment, auditClock);
    await hostRpcResult(
      "audit.initialize",
      auditInitialization(),
      (request) => cell.initializeAudit(request),
    );
    await hostRpcResult(
      "audit.execute",
      {
        kind: "append_audit_event",
        commandId: "audit-corruption-1",
        expectedSequence: 0,
        now: 100,
        authority: auditAuthority(),
        event: auditEvent(),
      },
      (request) => cell.executeAuditCommand(request),
    );
    const entryKey = [...storage.values.keys()].find((key) =>
      key.includes(".audit.v1.entry."));
    expect(entryKey).toBeDefined();
    const corrupted = structuredClone(storage.values.get(entryKey!)) as {
      entry: unknown;
    };
    corrupted.entry = null;
    storage.values.set(entryKey!, corrupted);
    storage.revision += 1;

    await expect(hostRpcResult(
      "audit.read",
      {
        afterSequence: 0,
        limit: 1,
        authority: auditAuthority(["audit.read"]),
        now: 101,
      },
      (request) => cell.readAuditEntries(request),
    )).rejects.toMatchObject({ code: "CORRUPT_STATE" });
  });

  it("does not recreate a normalized Audit genesis after either header is lost", async () => {
    for (const lostSuffix of [".audit.v1.head", ".audit.v1.anchor"]) {
      const storage = new FakeTransactionalStorage();
      const route = routedCellContext(
        storage,
        "AUDIT_CELL",
        auditCellName("tenant-1"),
      );
      const cell = new AuditCell(route.state, route.environment, auditClock);
      await hostRpcResult(
        "audit.initialize",
        auditInitialization(),
        (request) => cell.initializeAudit(request),
      );
      await hostRpcResult(
        "audit.execute",
        {
          kind: "append_audit_event",
          commandId: `audit-header-loss-${lostSuffix}`,
          expectedSequence: 0,
          now: 100,
          authority: auditAuthority(),
          event: auditEvent(),
        },
        (request) => cell.executeAuditCommand(request),
      );
      const lostKey = [...storage.values.keys()].find((key) =>
        key.endsWith(lostSuffix));
      expect(lostKey).toBeDefined();
      storage.values.delete(lostKey!);
      storage.revision += 1;

      await expect(hostRpcResult(
        "audit.initialize",
        auditInitialization(),
        (request) => cell.initializeAudit(request),
      )).rejects.toMatchObject({ code: "CORRUPT_STATE" });
      expect(storage.values.has(lostKey!)).toBe(false);
    }
  });

  it("fails closed when either normalized Audit command index copy is lost", async () => {
    for (const keyFragment of [
      ".audit.v1.command.",
      ".audit.v1.command-copy.",
    ]) {
      const storage = new FakeTransactionalStorage();
      const route = routedCellContext(
        storage,
        "AUDIT_CELL",
        auditCellName("tenant-1"),
      );
      const cell = new AuditCell(route.state, route.environment, auditClock);
      await hostRpcResult(
        "audit.initialize",
        auditInitialization(),
        (request) => cell.initializeAudit(request),
      );
      const command = {
        kind: "append_audit_event" as const,
        commandId: "audit-index-loss-1",
        expectedSequence: 0,
        now: 100,
        authority: auditAuthority(),
        event: auditEvent(),
      };
      await hostRpcResult(
        "audit.execute",
        command,
        (request) => cell.executeAuditCommand(request),
      );
      const indexKey = [...storage.values.keys()].find((key) =>
        key.includes(keyFragment));
      expect(indexKey).toBeDefined();
      storage.values.delete(indexKey!);
      storage.revision += 1;

      await expect(hostRpcResult(
        "audit.execute",
        command,
        (request) => cell.executeAuditCommand(request),
      )).rejects.toMatchObject({ code: "CORRUPT_STATE" });
    }
  });

  it("binds normalized Audit storage to its deterministic physical cell", async () => {
    const expectedPhysicalId = {
      equals: (other: unknown) => other === expectedPhysicalId,
      toString: () => "physical-audit-cell-expected",
    };
    const misroutedPhysicalId = {
      equals: (other: unknown) => other === misroutedPhysicalId,
      toString: () => "physical-audit-cell-misrouted",
    };
    const logicalName = auditCellName("tenant-1");
    const environment = {
      AUDIT_CELL: {
        idFromName: (name: string) => {
          if (name !== logicalName) {
            throw new Error("unexpected logical cell name");
          }
          return expectedPhysicalId;
        },
      },
    };
    const authoritativeStorage = new FakeTransactionalStorage();
    const authoritative = new AuditCell({
      id: expectedPhysicalId,
      storage: authoritativeStorage,
    } as never, environment);
    await expect(hostRpcResult(
      "audit.initialize",
      auditInitialization(),
      (request) => authoritative.initializeAudit(request),
    )).resolves.toEqual({ version: 0, replayed: false });

    const misroutedStorage = new FakeTransactionalStorage();
    const misrouted = new AuditCell({
      id: misroutedPhysicalId,
      storage: misroutedStorage,
    } as never, environment);
    await expect(hostRpcResult(
      "audit.initialize",
      auditInitialization(),
      (request) => misrouted.initializeAudit(request),
    )).rejects.toMatchObject({ code: "CELL_ID_MISMATCH" });
    expect(misroutedStorage.values.size).toBe(0);
  });

  it("preserves the aggregate item budget without rewriting prior Audit entries", async () => {
    const storage = new FakeTransactionalStorage();
    const route = routedCellContext(
      storage,
      "AUDIT_CELL",
      auditCellName("tenant-1"),
    );
    const cell = new AuditCell(route.state, route.environment, auditClock);
    await hostRpcResult(
      "audit.initialize",
      auditInitialization(),
      (request) => cell.initializeAudit(request),
    );
    const metadata = { items: Array.from({ length: 50_000 }, () => null) };
    await expect(hostRpcResult(
      "audit.execute",
      {
        kind: "append_audit_event",
        commandId: "audit-item-budget-1",
        expectedSequence: 0,
        now: 100,
        authority: auditAuthority(),
        event: { ...auditEvent(), metadata },
      },
      (request) => cell.executeAuditCommand(request),
    )).resolves.toMatchObject({ version: 1, replayed: false });
    await expect(hostRpcResult(
      "audit.execute",
      {
        kind: "append_audit_event",
        commandId: "audit-item-budget-2",
        expectedSequence: 1,
        now: 101,
        authority: auditAuthority(),
        event: { ...auditEvent(), timestamp: 101, metadata },
      },
      (request) => cell.executeAuditCommand(request),
    )).rejects.toMatchObject({ code: "RESOURCE_EXHAUSTED" });
    expect(auditReadEntries(await hostRpcResult(
      "audit.read",
      {
        afterSequence: 0,
        limit: 10,
        authority: auditAuthority(["audit.read"]),
        now: 102,
      },
      (request) => cell.readAuditEntries(request),
    ))).toHaveLength(1);
  });

  it("prunes a checkpointed Audit prefix so appends continue past the lifetime limit", async () => {
    const harness = await auditHarness();
    const padding = "x".repeat(60_000);
    const appended: number[] = [];
    const pressures: string[] = [];
    let exhaustedAt: number | null = null;
    let sequence = 0;
    // About 50 such events fill the retained segment; fill it more than twice.
    for (let attempt = 0; attempt < 120; attempt += 1) {
      try {
        await harness.append(sequence, { padding });
        sequence += 1;
        appended.push(sequence);
        pressures.push((await harness.status()).capacity.pressure);
      } catch (error) {
        expect(error).toMatchObject({ code: "RESOURCE_EXHAUSTED" });
        exhaustedAt ??= sequence;
        // The reserve keeps checkpoint and prune possible in a full segment.
        const before = await harness.status();
        expect(before.capacity.pressure).toBe("critical");
        const retained = await harness.read(before.retention.throughSequence, 1_000);
        const last = retained.at(-1)!;
        expect(last.sequence).toBe(sequence);
        const checkpoint = await harness.checkpoint(last.sequence, last.hash);
        await harness.prune(checkpoint.sequence, last.sequence, last.hash);
        sequence += 2;
        const after = await harness.status();
        expect(after.sequence).toBe(sequence);
        expect(after.retention).toEqual({
          throughSequence: last.sequence,
          throughHash: last.hash,
        });
        expect(after.retainedEntries).toBe(2);
        expect(after.capacity.pressure).toBe("normal");
      }
    }
    expect(exhaustedAt).not.toBeNull();
    expect(appended.length).toBeGreaterThan(2 * exhaustedAt!);
    // Pressure is reported before the first append fails.
    const firstWarning = pressures.indexOf("warning");
    const firstCritical = pressures.indexOf("critical");
    expect(firstWarning).toBeGreaterThan(0);
    expect(firstCritical).toBeGreaterThan(firstWarning);
    expect(firstCritical).toBeLessThan(exhaustedAt!);

    const final = await harness.status();
    expect(final.sequence).toBeGreaterThan(exhaustedAt! * 2);
    expect(final.capacity.encodedBytes).toBeLessThanOrEqual(
      final.capacity.appendLimitEncodedBytes,
    );
    const entryKeys = [...harness.storage.values.keys()].filter((key) =>
      key.includes(".audit.v1.entry."));
    expect(entryKeys).toHaveLength(final.retainedEntries);
    const indexKeys = [...harness.storage.values.keys()].filter((key) =>
      key.includes(".audit.v1.command."));
    expect(indexKeys).toHaveLength(final.retainedEntries);
  });

  it("answers Audit reads inside the pruned prefix as pruned and chains from the prune point", async () => {
    const harness = await auditHarness();
    for (let sequence = 0; sequence < 4; sequence += 1) {
      await harness.append(sequence);
    }
    const [, , third] = await harness.read(0, 10);
    await harness.checkpoint(third!.sequence, third!.hash);
    await harness.prune(5, 3, third!.hash);
    await harness.append(6);

    for (const afterSequence of [0, 1, 2]) {
      await expect(harness.readResult(afterSequence, 10)).resolves.toEqual({
        kind: "pruned",
        retention: { throughSequence: 3, throughHash: third!.hash },
      });
    }
    const page = await harness.readResult(3, 10);
    expect(page.kind).toBe("entries");
    const retained = auditReadEntries(page);
    expect(retained.map((entry) => entry.sequence)).toEqual([4, 5, 6, 7]);
    expect(retained[0]!.previousHash).toBe(third!.hash);
    for (const [index, entry] of retained.entries()) {
      expect(entry.previousHash).toBe(index === 0 ? third!.hash : retained[index - 1]!.hash);
    }
    expect(auditReadEntries(await harness.readResult(5, 1)).map((entry) => entry.sequence))
      .toEqual([6]);

    const retentionKey = [...harness.storage.values.keys()].find((key) =>
      key.endsWith(".audit.v1.retention"));
    expect(retentionKey).toBeDefined();
    const original = structuredClone(harness.storage.values.get(retentionKey!));
    const rebased = structuredClone(original) as { throughHash: string };
    rebased.throughHash = retained[0]!.hash;
    harness.storage.values.set(retentionKey!, rebased);
    harness.storage.revision += 1;
    await expect(harness.readResult(3, 10)).rejects.toMatchObject({ code: "CORRUPT_STATE" });
    harness.storage.values.delete(retentionKey!);
    harness.storage.revision += 1;
    await expect(harness.readResult(3, 10)).rejects.toMatchObject({ code: "CORRUPT_STATE" });
    harness.storage.values.set(retentionKey!, original);
    harness.storage.revision += 1;
    await expect(harness.readResult(3, 10)).resolves.toMatchObject({ kind: "entries" });
  });

  it("refuses Audit prunes that no retained signed checkpoint covers", async () => {
    const harness = await auditHarness();
    for (let sequence = 0; sequence < 3; sequence += 1) {
      await harness.append(sequence);
    }
    const [first, second, third] = await harness.read(0, 10);
    await expect(harness.prune(3, 2, second!.hash)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });
    await harness.checkpoint(2, second!.hash);
    await expect(harness.prune(4, 3, third!.hash)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });
    await expect(harness.prune(4, 2, first!.hash)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });
    await expect(harness.checkpoint(3, second!.hash)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });
    await expect(harness.checkpoint(3, third!.hash, { forgeSignature: true }))
      .rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    await expect(harness.prune(4, 2, second!.hash, ["audit.append", "audit.checkpoint"]))
      .rejects.toMatchObject({ code: "PERMISSION_DENIED" });
    expect((await harness.status()).retention.throughSequence).toBe(0);

    await harness.prune(4, 2, second!.hash);
    await expect(harness.prune(4, 2, second!.hash, undefined, "prune-again"))
      .rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    const status = await harness.status();
    expect(status).toMatchObject({
      sequence: 5,
      retention: { throughSequence: 2, throughHash: second!.hash },
      retainedEntries: 3,
      latestCheckpoint: { sequence: 4, throughSequence: 2, throughHash: second!.hash },
    });
  });

  it("expires Audit receipts with their pruned entries and keeps retained replay", async () => {
    const harness = await auditHarness();
    for (let sequence = 0; sequence < 3; sequence += 1) {
      await harness.append(sequence);
    }
    const [, second, third] = await harness.read(0, 10);
    await harness.checkpoint(3, third!.hash);
    await harness.prune(4, 2, second!.hash);

    await expect(harness.append(0)).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    await expect(harness.append(1)).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    await expect(harness.append(2)).resolves.toMatchObject({ replayed: true, version: 5 });
    await expect(harness.checkpoint(3, third!.hash, { expectedSequence: 3 })).resolves
      .toMatchObject({
      replayed: true,
      sequence: 4,
    });
    await expect(harness.append(5)).resolves.toMatchObject({ replayed: false, version: 6 });
  });

  it("bounds Audit event time by the cell clock and orders the chain by sequence", async () => {
    let now = 1_000;
    const harness = await auditHarness({ clock: () => now });
    const future = 1_000 + AUDIT_EVENT_FUTURE_TOLERANCE_MS + 1;
    // A caller-chosen now does not move the cell clock.
    await expect(harness.execute({
      ...harness.appendCommand(0),
      now: future,
      event: { ...auditEvent(), timestamp: future },
    })).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });

    // An event stamped ahead within the tolerance does not lock out the
    // callers whose clocks are behind it, nor checkpoint and prune.
    await harness.execute({
      ...harness.appendCommand(0),
      event: { ...auditEvent(), timestamp: future - 1 },
    });
    await harness.execute({
      ...harness.appendCommand(1),
      event: { ...auditEvent(), timestamp: 1_000 },
    });
    const second = (await harness.read(0, 10))[1]!;
    await harness.checkpoint(2, second.hash);
    await harness.execute(harness.pruneCommand(3, 3, 2, second.hash));
    await harness.append(4);
    const entries = await harness.read(2, 10);
    expect(entries.map((entry) => [entry.sequence, entry.event.eventType])).toEqual([
      [3, "audit.checkpoint"],
      [4, "audit.prune"],
      [5, auditEvent().eventType],
    ]);
    // Maintenance entries carry the cell's time, not the command's.
    expect(entries[0]!.event.timestamp).toBe(1_000);

    // Authority validity is judged at the cell clock on every path.
    now = 20_000;
    await expect(harness.append(5)).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
    await expect(harness.status()).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
    await expect(harness.readResult(0, 10)).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
  });

  it("refuses Audit checkpoints and prunes without a pinned checkpoint key", async () => {
    const unpinned = await auditHarness({ checkpointKeys: undefined });
    for (let sequence = 0; sequence < 3; sequence += 1) {
      await unpinned.append(sequence);
    }
    const [, second, third] = await unpinned.read(0, 10);
    await expect(unpinned.checkpoint(3, third!.hash)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });
    await expect(unpinned.execute(unpinned.pruneCommand(3, 3, 2, second!.hash)))
      .rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    await expect(unpinned.append(3)).resolves.toMatchObject({ replayed: false, version: 4 });

    const otherSigner = await crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"],
    ) as CryptoKeyPair;
    const selfSigned = await auditHarness({ signer: otherSigner });
    for (let sequence = 0; sequence < 3; sequence += 1) {
      await selfSigned.append(sequence);
    }
    const [, , selfThird] = await selfSigned.read(0, 10);
    await expect(selfSigned.checkpoint(3, selfThird!.hash)).rejects.toMatchObject({
      code: "PERMISSION_DENIED",
    });
    expect((await selfSigned.status()).sequence).toBe(3);

    const pinned = await auditHarness({
      signer: otherSigner,
      checkpointKeys: {
        keys: [{
          keyId: "checkpoint-v1",
          publicKeyHex: hexBytes(
            new Uint8Array(await crypto.subtle.exportKey("raw", otherSigner.publicKey)),
          ),
        }],
      },
    });
    for (let sequence = 0; sequence < 3; sequence += 1) {
      await pinned.append(sequence);
    }
    const [, pinnedSecond, pinnedThird] = await pinned.read(0, 10);
    await expect(pinned.checkpoint(3, pinnedThird!.hash)).resolves.toMatchObject({
      replayed: false,
      sequence: 4,
    });
    await expect(pinned.prune(4, 2, pinnedSecond!.hash)).resolves.toMatchObject({
      replayed: false,
      version: 5,
    });
  });

  it("replays committed Audit maintenance after its signer key is rotated out", async () => {
    const harness = await auditHarness();
    for (let sequence = 0; sequence < 3; sequence += 1) {
      await harness.append(sequence);
    }
    const [, second, third] = await harness.read(0, 10);
    const checkpoint = await harness.checkpointCommand(3, 3, third!.hash);
    const checkpointed = await harness.execute(checkpoint);
    const prune = harness.pruneCommand(4, 4, 2, second!.hash);
    const pruned = await harness.execute(prune);

    const rotatedSigner = await crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"],
    ) as CryptoKeyPair;
    const rotatedKeys = {
      keys: [{
        keyId: "checkpoint-v2",
        publicKeyHex: hexBytes(
          new Uint8Array(await crypto.subtle.exportKey("raw", rotatedSigner.publicKey)),
        ),
      }],
    };
    for (const checkpointKeys of [rotatedKeys, undefined]) {
      const reopened = await auditHarness({ storage: harness.storage, checkpointKeys });
      // A retry of committed maintenance answers with its receipt.
      await expect(reopened.execute(checkpoint))
        .resolves.toEqual({ ...checkpointed, replayed: true, version: 5 });
      await expect(reopened.execute(prune))
        .resolves.toEqual({ ...pruned, replayed: true });
      expect((await reopened.status()).sequence).toBe(5);
    }
    // A new checkpoint signed with the rotated-out key is still refused.
    const rotated = await auditHarness({ storage: harness.storage, checkpointKeys: rotatedKeys });
    await expect(rotated.execute(await rotated.checkpointCommand(5, 4, (await rotated.read(3, 1))[0]!.hash)))
      .rejects.toMatchObject({ code: "PERMISSION_DENIED" });
  });

  it("fails only Audit maintenance closed on a malformed checkpoint key binding", async () => {
    for (const checkpointKeys of [
      "not json",
      { keys: [] },
      { keys: [{ keyId: "checkpoint-v1", publicKeyHex: "00".repeat(32) }] },
      { keys: [{ keyId: "checkpoint-v1", publicKeyHex: `01${"00".repeat(31)}` }] },
      { keys: [{ keyId: "checkpoint-v1", publicKeyHex: "ab" }] },
    ]) {
      // The cell is constructed and initialized; appends and reads need no key.
      const harness = await auditHarness({ checkpointKeys });
      for (let sequence = 0; sequence < 3; sequence += 1) {
        await harness.append(sequence);
      }
      const [, second, third] = await harness.read(0, 10);
      await expect(harness.checkpoint(3, third!.hash)).rejects.toMatchObject({
        code: "FAILED_PRECONDITION",
      });
      await expect(harness.execute(harness.pruneCommand(3, 3, 2, second!.hash)))
        .rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
      expect((await harness.status()).sequence).toBe(3);
    }
  });

  it("matches the pure Audit aggregate's retained state, entries, and size", async () => {
    const harness = await auditHarness();
    let pure = createAuditState(auditInitialization());
    const commands: AuditCommand[] = [];
    for (let sequence = 0; sequence < 4; sequence += 1) {
      commands.push(harness.appendCommand(sequence, { padding: "y".repeat(100 * sequence) }));
    }
    const trust = auditCheckpointTrustPolicy(AUDIT_CHECKPOINT_KEYS);
    for (const command of commands) {
      await harness.execute(command);
      pure = (await applyAuditCommand(pure, command, [], auditClock())).state;
    }
    const third = pure.entries[2]!;
    const checkpoint = await harness.checkpointCommand(4, 3, third.hash);
    await harness.execute(checkpoint);
    pure = (await applyAuditCommand(pure, checkpoint, trust, auditClock())).state;
    const prune = harness.pruneCommand(5, 5, 3, third.hash);
    await harness.execute(prune);
    pure = (await applyAuditCommand(pure, prune, trust, auditClock())).state;
    const after = harness.appendCommand(6, { padding: "z" });
    await harness.execute(after);
    pure = (await applyAuditCommand(pure, after, [], auditClock())).state;

    const status = await harness.status();
    expect(status.sequence).toBe(pure.sequence);
    expect(status.headHash).toBe(pure.headHash);
    expect(status.retention).toEqual(pure.retention);
    expect(status.retainedEntries).toBe(pure.entries.length);
    expect(status.capacity.encodedBytes).toBe(encodeCanonicalCbor(pure).byteLength);
    expect(await harness.readResult(3, 10)).toEqual(
      await readAuditEntries(pure, 3, 10, auditAuthority(["audit.read"]), 1_000),
    );
  });

  it("constructs collision-free deterministic names for every aggregate identity", () => {
    expect(workspaceCellName("tenant-1", "workspace-1")).toContain("workspace");
    expect(extensionStateCellName(extensionInitialization())).toContain("extension-state");
    expect(capabilityGenerationCellName(generationInitialization())).toContain(
      "capability-generation",
    );
    expect(auditCellName("tenant-1")).toContain("audit");
    const names = new Set([
      sessionCellName("tenant-1", "shared"),
      workspaceCellName("tenant-1", "shared"),
      userCellName("tenant-1", "shared"),
      auditCellName("shared"),
    ]);
    expect(names.size).toBe(4);
  });
});
