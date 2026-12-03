import { describe, expect, it } from "vitest";

import {
  AUDIT_EVENT_FUTURE_TOLERANCE_MS,
  AUDIT_GENESIS_HASH,
  applyAuditCommand,
  auditCheckpointSigningMessage,
  auditCheckpointTrustPolicy,
  createAuditState,
  readAuditEntries,
  validateAuditState,
  type AuditAggregateState,
  type AuditCheckpointAttestation,
  type AuditCommand,
  type AuditEventInput,
  type ControlAuthoritySnapshot,
} from "../src/control/index.ts";
import { AUDIT_STATE_MAX_BYTES } from "../src/control/validation.ts";

function authority(
  overrides: Partial<ControlAuthoritySnapshot> = {},
): ControlAuthoritySnapshot {
  return {
    serviceBinding: "state",
    tenantId: "tenant-1",
    actorUserId: "admin-1",
    subjectKind: "tenant",
    subjectId: "tenant-1",
    roles: ["tenant-admin"],
    permissions: ["audit.append", "audit.read"],
    authorizationGeneration: 3,
    currentAuthorizationGeneration: 3,
    issuedAt: 1,
    expiresAt: 10_000,
    ...overrides,
  };
}

function event(overrides: Partial<AuditEventInput> = {}): AuditEventInput {
  return {
    timestamp: 100,
    actorUserId: "admin-1",
    eventType: "generation.rotation",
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
      invocationId: "rotation-1",
    },
    metadata: { generationKind: "workspace-security", from: 7, to: 8 },
    ...overrides,
  };
}

function state(): AuditAggregateState {
  return createAuditState({ tenantId: "tenant-1" });
}

const checkpointKeys = await crypto.subtle.generateKey(
  { name: "Ed25519" },
  true,
  ["sign", "verify"],
) as CryptoKeyPair;
const checkpointPublicKey = new Uint8Array(
  await crypto.subtle.exportKey("raw", checkpointKeys.publicKey),
);

async function signedCheckpoint(
  throughSequence: number,
  throughHash: AuditCheckpointAttestation["throughHash"],
): Promise<AuditCheckpointAttestation> {
  const keyId = "checkpoint-v1";
  const message = await auditCheckpointSigningMessage(
    "tenant-1",
    throughSequence,
    throughHash,
    keyId,
  );
  return {
    throughSequence,
    throughHash,
    keyId,
    publicKey: checkpointPublicKey,
    signature: new Uint8Array(
      await crypto.subtle.sign({ name: "Ed25519" }, checkpointKeys.privateKey, message),
    ),
  };
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

const checkpointTrust = auditCheckpointTrustPolicy({
  keys: [{ keyId: "checkpoint-v1", publicKeyHex: hex(checkpointPublicKey) }],
});

function applyTrusted(current: AuditAggregateState, command: AuditCommand) {
  return applyAuditCommand(current, command, checkpointTrust);
}

const retentionAuthority = authority({
  permissions: ["audit.append", "audit.checkpoint", "audit.prune", "audit.read"],
});

async function appendEvents(
  initial: AuditAggregateState,
  count: number,
): Promise<AuditAggregateState> {
  let current = initial;
  for (let index = 0; index < count; index += 1) {
    const sequence = current.sequence;
    current = (await applyAuditCommand(current, {
      kind: "append_audit_event",
      commandId: `audit-${sequence + 1}`,
      expectedSequence: sequence,
      now: 100 + sequence,
      authority: authority(),
      event: event({ timestamp: 100 + sequence }),
    })).state;
  }
  return current;
}

function hashAt(current: AuditAggregateState, sequence: number) {
  const entry = current.entries.find((candidate) => candidate.sequence === sequence);
  if (entry === undefined) {
    throw new Error(`entry ${sequence} is not retained`);
  }
  return entry.hash;
}

async function checkpointCommand(
  current: AuditAggregateState,
  throughSequence: number,
  commandId = `checkpoint-${current.sequence + 1}`,
): Promise<AuditCommand> {
  return {
    kind: "record_audit_checkpoint",
    commandId,
    expectedSequence: current.sequence,
    now: 100 + current.sequence,
    authority: retentionAuthority,
    checkpoint: await signedCheckpoint(throughSequence, hashAt(current, throughSequence)),
  };
}

function pruneCommand(
  current: AuditAggregateState,
  checkpointSequence: number,
  throughSequence: number,
): AuditCommand {
  return {
    kind: "prune_audit_prefix",
    commandId: `prune-${current.sequence + 1}`,
    expectedSequence: current.sequence,
    now: 100 + current.sequence,
    authority: retentionAuthority,
    checkpointSequence,
    throughSequence,
    throughHash: hashAt(current, throughSequence),
  };
}

describe("Audit aggregate", () => {
  it("leaves host routing headroom inside the 4 MiB isolate-safe record cap", () => {
    expect(AUDIT_STATE_MAX_BYTES).toBe(3 * 1_048_576);
  });

  it("paginates reads only after tenant-level audit ACL validation", async () => {
    const committed = await applyAuditCommand(state(), {
      kind: "append_audit_event",
      commandId: "audit-read-1",
      expectedSequence: 0,
      now: 100,
      authority: authority(),
      event: event(),
    });
    const entries = await readAuditEntries(
      committed.state,
      0,
      10,
      authority({ permissions: ["audit.read"] }),
      101,
    );
    expect(entries).toEqual({
      kind: "entries",
      retention: { throughSequence: 0, throughHash: AUDIT_GENESIS_HASH },
      entries: committed.state.entries,
    });
    expect(entries.kind === "entries" && entries.entries).not.toBe(committed.state.entries);
    await expect(
      readAuditEntries(
        committed.state,
        0,
        10,
        authority({ tenantId: "tenant-2", subjectId: "tenant-2", permissions: ["audit.read"] }),
        101,
      ),
    ).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
  });

  it("appends a monotonic, replay-safe hash chain without mutating prior state", async () => {
    const initial = state();
    const firstCommand = {
      kind: "append_audit_event" as const,
      commandId: "audit-1",
      expectedSequence: 0,
      now: 100,
      authority: authority(),
      event: event(),
    };
    const first = await applyAuditCommand(initial, firstCommand);
    expect(initial.entries).toEqual([]);
    expect(first.state.sequence).toBe(1);
    expect(first.state.entries[0]?.previousHash).toBe(AUDIT_GENESIS_HASH);
    expect(first.state.entries[0]?.hash).toBe(first.state.headHash);

    const second = await applyAuditCommand(first.state, {
      kind: "append_audit_event",
      commandId: "audit-2",
      expectedSequence: 1,
      now: 110,
      authority: authority(),
      event: event({ timestamp: 110, eventType: "runtime.activate" }),
    });
    expect(second.state.sequence).toBe(2);
    expect(second.state.entries[1]?.previousHash).toBe(first.state.headHash);
    await expect(validateAuditState(second.state)).resolves.toBeUndefined();

    const replay = await applyAuditCommand(second.state, {
      ...firstCommand,
      now: 120,
      authority: authority({
        authorizationGeneration: 4,
        currentAuthorizationGeneration: 4,
        issuedAt: 115,
        expiresAt: 20_000,
      }),
    });
    expect(replay.replayed).toBe(true);
    expect(replay.state).toBe(second.state);
    expect(replay.outcome.sequence).toBe(1);
  });

  it("detects entry modification, removal, reordering, and head substitution", async () => {
    const first = await applyAuditCommand(state(), {
      kind: "append_audit_event",
      commandId: "audit-1",
      expectedSequence: 0,
      now: 100,
      authority: authority(),
      event: event(),
    });
    const second = await applyAuditCommand(first.state, {
      kind: "append_audit_event",
      commandId: "audit-2",
      expectedSequence: 1,
      now: 101,
      authority: authority(),
      event: event({ timestamp: 101, eventType: "policy.change" }),
    });

    const modified = structuredClone(second.state);
    modified.entries[0]!.event.result = "failure";
    await expect(validateAuditState(modified)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });

    const removed = structuredClone(second.state);
    removed.entries.shift();
    await expect(validateAuditState(removed)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });

    const reordered = structuredClone(second.state);
    reordered.entries.reverse();
    await expect(validateAuditState(reordered)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });

    const changedHead = structuredClone(second.state);
    changedHead.headHash = AUDIT_GENESIS_HASH;
    await expect(validateAuditState(changedHead)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });

    const transplantedTenant = structuredClone(second.state);
    transplantedTenant.tenantId = "tenant-2";
    await expect(validateAuditState(transplantedTenant)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });
  });

  it("binds each receipt command identity and digest into the audit chain", async () => {
    const committed = await applyAuditCommand(state(), {
      kind: "append_audit_event",
      commandId: "audit-1",
      expectedSequence: 0,
      now: 100,
      authority: authority(),
      event: event(),
    });

    const relabeled = structuredClone(committed.state);
    relabeled.commandReceipts[0]!.commandId = "audit-relabeled";
    await expect(validateAuditState(relabeled)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });

    const digestSubstituted = structuredClone(committed.state);
    digestSubstituted.commandReceipts[0]!.commandDigest = `sha256:${"f".repeat(64)}`;
    await expect(validateAuditState(digestSubstituted)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });
  });

  it("enforces tenant ACL, event exact shape, timestamp bound, and metadata hygiene", async () => {
    const initial = state();
    const base = {
      kind: "append_audit_event" as const,
      commandId: "audit-1",
      expectedSequence: 0,
      now: 100,
      authority: authority(),
      event: event(),
    };
    await expect(
      applyAuditCommand(initial, {
        ...base,
        authority: authority({ tenantId: "tenant-2", subjectId: "tenant-2" }),
      }),
    ).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
    await expect(
      applyAuditCommand(initial, {
        ...base,
        authority: authority({ permissions: ["audit.read"] }),
      }),
    ).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
    await expect(
      applyAuditCommand(initial, {
        ...base,
        event: { ...event(), unexpected: true } as never,
      }),
    ).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    await expect(
      applyAuditCommand(initial, {
        ...base,
        event: event({ metadata: { rawSecret: "do-not-log" } }),
      }),
    ).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });

    await expect(
      applyAuditCommand(initial, {
        ...base,
        event: event({ timestamp: 100 + AUDIT_EVENT_FUTURE_TOLERANCE_MS + 1 }),
      }),
    ).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });

    // The chain is ordered by sequence; an event timestamp is the caller's
    // claim and may be earlier than its predecessor's.
    const first = await applyAuditCommand(initial, base);
    const second = await applyAuditCommand(first.state, {
      ...base,
      commandId: "audit-2",
      expectedSequence: 1,
      now: 101,
      event: event({ timestamp: 99 }),
    });
    expect(second.state.entries.map((entry) => entry.event.timestamp)).toEqual([
      event().timestamp,
      99,
    ]);
  });

  it("rejects sequence races, idempotency conflicts, and oversized events", async () => {
    const initial = state();
    const base = {
      kind: "append_audit_event" as const,
      commandId: "audit-1",
      expectedSequence: 0,
      now: 100,
      authority: authority(),
      event: event(),
    };
    const winner = await applyAuditCommand(initial, base);
    await expect(
      applyAuditCommand(winner.state, {
        ...base,
        commandId: "audit-2",
      }),
    ).rejects.toMatchObject({ code: "CONFLICT" });
    await expect(
      applyAuditCommand(winner.state, {
        ...base,
        event: event({ eventType: "different" }),
      }),
    ).rejects.toMatchObject({ code: "IDEMPOTENCY_CONFLICT" });
    await expect(
      applyAuditCommand(initial, {
        ...base,
        event: event({ metadata: { huge: "x".repeat(100_000) } }),
      }),
    ).rejects.toMatchObject({ code: "RESOURCE_EXHAUSTED" });
  });

  it("prunes a checkpointed prefix, keeps appending, and verifies from the prune point", async () => {
    const appended = await appendEvents(state(), 3);
    const checkpointed = (await applyTrusted(
      appended,
      await checkpointCommand(appended, 3),
    )).state;
    expect(checkpointed.entries.at(-1)?.event).toMatchObject({
      eventType: "audit.checkpoint",
      metadata: { throughSequence: 3, throughHash: hashAt(appended, 3) },
    });
    const pruned = await applyTrusted(checkpointed, pruneCommand(checkpointed, 4, 3));
    expect(pruned.outcome).toMatchObject({ kind: "audit_event_appended", sequence: 5 });
    expect(pruned.state.retention).toEqual({
      throughSequence: 3,
      throughHash: hashAt(appended, 3),
    });
    expect(pruned.state.entries.map((entry) => entry.sequence)).toEqual([4, 5]);
    expect(pruned.state.commandReceipts.map((receipt) => receipt.committedSequence))
      .toEqual([4, 5]);
    expect(pruned.state.entries[0]?.previousHash).toBe(pruned.state.retention.throughHash);
    expect(pruned.state.entries[1]?.event).toMatchObject({
      eventType: "audit.prune",
      metadata: { checkpointSequence: 4, throughSequence: 3 },
    });
    await expect(validateAuditState(pruned.state)).resolves.toBeUndefined();

    const continued = await appendEvents(pruned.state, 2);
    expect(continued.sequence).toBe(7);
    const readAuthority = authority({ permissions: ["audit.read"] });
    await expect(readAuditEntries(continued, 0, 10, readAuthority, 200)).resolves.toEqual({
      kind: "pruned",
      retention: continued.retention,
    });
    await expect(readAuditEntries(continued, 2, 10, readAuthority, 200)).resolves
      .toMatchObject({ kind: "pruned" });
    const page = await readAuditEntries(continued, 3, 10, readAuthority, 200);
    expect(page.kind === "entries" && page.entries.map((entry) => entry.sequence))
      .toEqual([4, 5, 6, 7]);

    const rebased = structuredClone(continued);
    rebased.retention.throughHash = hashAt(continued, 4);
    await expect(validateAuditState(rebased)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });
    const unanchored = structuredClone(continued);
    unanchored.retention = { throughSequence: 0, throughHash: AUDIT_GENESIS_HASH };
    await expect(validateAuditState(unanchored)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });
  });

  it("refuses prunes no retained checkpoint covers and unverifiable checkpoints", async () => {
    const appended = await appendEvents(state(), 3);
    const checkpointed = (await applyTrusted(
      appended,
      await checkpointCommand(appended, 2),
    )).state;
    await expect(applyTrusted(checkpointed, pruneCommand(checkpointed, 4, 3)))
      .rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    await expect(applyTrusted(checkpointed, {
      ...pruneCommand(checkpointed, 3, 2),
    })).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    await expect(applyTrusted(checkpointed, {
      ...pruneCommand(checkpointed, 4, 2),
      throughHash: hashAt(checkpointed, 1),
    })).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    await expect(applyTrusted(checkpointed, {
      ...pruneCommand(checkpointed, 4, 2),
      authority: authority(),
    })).rejects.toMatchObject({ code: "PERMISSION_DENIED" });

    const forged = await checkpointCommand(checkpointed, 3);
    if (forged.kind !== "record_audit_checkpoint") {
      throw new Error("expected a checkpoint command");
    }
    const signature = forged.checkpoint.signature.slice();
    signature[0] ^= 0xff;
    await expect(applyTrusted(checkpointed, {
      ...forged,
      checkpoint: { ...forged.checkpoint, signature },
    })).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    const misplaced = await signedCheckpoint(3, hashAt(checkpointed, 2));
    await expect(applyTrusted(checkpointed, {
      ...forged,
      checkpoint: misplaced,
    })).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    await expect(applyTrusted(checkpointed, {
      kind: "append_audit_event",
      commandId: "audit-forged-checkpoint",
      expectedSequence: checkpointed.sequence,
      now: 200,
      authority: authority(),
      event: event({ timestamp: 200, eventType: "audit.checkpoint" }),
    })).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });

    const pruned = (await applyTrusted(
      checkpointed,
      pruneCommand(checkpointed, 4, 2),
    )).state;
    expect(pruned.retention.throughSequence).toBe(2);
    await expect(applyTrusted(pruned, {
      ...pruneCommand(pruned, 4, 3),
    })).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
  });

  it("expires command receipts with their pruned entries", async () => {
    const appended = await appendEvents(state(), 3);
    const checkpoint = await checkpointCommand(appended, 3);
    const checkpointed = (await applyTrusted(appended, checkpoint)).state;
    const pruned = (await applyTrusted(
      checkpointed,
      pruneCommand(checkpointed, 4, 3),
    )).state;

    await expect(applyTrusted(pruned, {
      kind: "append_audit_event",
      commandId: "audit-1",
      expectedSequence: 0,
      now: 100,
      authority: authority(),
      event: event({ timestamp: 100 }),
    })).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    await expect(applyTrusted(pruned, {
      kind: "append_audit_event",
      commandId: "audit-3",
      expectedSequence: 2,
      now: 102,
      authority: authority(),
      event: event({ timestamp: 102 }),
    })).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    const replay = await applyTrusted(pruned, checkpoint);
    expect(replay).toMatchObject({ replayed: true, outcome: { sequence: 4 } });
    expect(replay.state).toBe(pruned);
  });

  it("refuses checkpoints and prunes unless a pinned key signed the checkpoint", async () => {
    const appended = await appendEvents(state(), 3);
    const checkpoint = await checkpointCommand(appended, 3);
    await expect(applyAuditCommand(appended, checkpoint)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });
    const checkpointed = (await applyTrusted(appended, checkpoint)).state;
    const prune = pruneCommand(checkpointed, 4, 3);
    await expect(applyAuditCommand(checkpointed, prune)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });
    await expect(appendEvents(checkpointed, 1)).resolves.toMatchObject({ sequence: 5 });

    const otherKeys = await crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"],
    ) as CryptoKeyPair;
    const otherPublicKey = new Uint8Array(
      await crypto.subtle.exportKey("raw", otherKeys.publicKey),
    );
    const message = await auditCheckpointSigningMessage(
      "tenant-1",
      3,
      hashAt(appended, 3),
      "checkpoint-v1",
    );
    const selfSigned = {
      ...checkpoint,
      checkpoint: {
        throughSequence: 3,
        throughHash: hashAt(appended, 3),
        keyId: "checkpoint-v1",
        publicKey: otherPublicKey,
        signature: new Uint8Array(
          await crypto.subtle.sign({ name: "Ed25519" }, otherKeys.privateKey, message),
        ),
      },
    } as AuditCommand;
    await expect(applyTrusted(appended, selfSigned)).rejects.toMatchObject({
      code: "PERMISSION_DENIED",
    });
    const otherTrust = auditCheckpointTrustPolicy({
      keys: [{ keyId: "checkpoint-v2", publicKeyHex: hex(otherPublicKey) }],
    });
    await expect(applyAuditCommand(appended, checkpoint, otherTrust)).rejects.toMatchObject({
      code: "PERMISSION_DENIED",
    });
    // A checkpoint authorizes a prune only while its signer is still pinned.
    await expect(applyAuditCommand(checkpointed, prune, otherTrust)).rejects.toMatchObject({
      code: "FAILED_PRECONDITION",
    });
    const rotated = auditCheckpointTrustPolicy({
      keys: [
        { keyId: "checkpoint-v1", publicKeyHex: hex(checkpointPublicKey) },
        { keyId: "checkpoint-v2", publicKeyHex: hex(otherPublicKey) },
      ],
    });
    await expect(applyAuditCommand(checkpointed, prune, rotated)).resolves.toMatchObject({
      replayed: false,
      outcome: { sequence: 5 },
    });
  });

  it("loads only canonical prime-order checkpoint keys with unique IDs", () => {
    const valid = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
    const policy = (keys: unknown) => auditCheckpointTrustPolicy({ keys });
    expect(auditCheckpointTrustPolicy(undefined)).toEqual([]);
    expect(policy([{ keyId: "checkpoint-v1", publicKeyHex: valid }])).toHaveLength(1);
    expect(auditCheckpointTrustPolicy(
      JSON.stringify({ keys: [{ keyId: "checkpoint-v1", publicKeyHex: valid }] }),
    )).toHaveLength(1);
    const orderTwo = `ec${"ff".repeat(30)}7f`;
    const invalidKeys = {
      identity: `01${"00".repeat(31)}`,
      "non-canonical identity": `01${"00".repeat(30)}80`,
      "order two": orderTwo,
      "order four": "00".repeat(32),
      "mixed order": "03b5939c1d63adf5410aaf84ecd13a066ab889514141846dbde11596ebb92dd3",
      "off curve": `02${"00".repeat(31)}`,
      "non-canonical y": `ee${"ff".repeat(30)}7f`,
      short: valid.slice(0, 62),
      uppercase: valid.toUpperCase(),
      "not hex": `zz${valid.slice(2)}`,
    };
    for (const [name, publicKeyHex] of Object.entries(invalidKeys)) {
      expect(() => policy([{ keyId: "checkpoint-v1", publicKeyHex }]), name).toThrow(
        expect.objectContaining({ code: "FAILED_PRECONDITION" }),
      );
    }
    for (const malformed of [
      { keys: [] },
      { keys: Array.from({ length: 9 }, (_, index) => ({
        keyId: `checkpoint-${index}`,
        publicKeyHex: valid,
      })) },
      { keys: [{ keyId: "checkpoint-v1", publicKeyHex: valid }], extra: true },
      { keys: [{ keyId: "Checkpoint", publicKeyHex: valid }] },
      { keys: [{ keyId: "checkpoint-v1", publicKeyHex: valid, extra: 1 }] },
      {
        keys: [
          { keyId: "checkpoint-v1", publicKeyHex: valid },
          { keyId: "checkpoint-v1", publicKeyHex: valid },
        ],
      },
      "not json",
      null,
    ]) {
      expect(() => auditCheckpointTrustPolicy(malformed)).toThrow(
        expect.objectContaining({ code: "FAILED_PRECONDITION" }),
      );
    }
  });
});
