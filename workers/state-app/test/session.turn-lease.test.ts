import { describe, expect, it } from "vitest";
import { digestBytes, encodeCanonicalCbor, type AgentCheckpoint, type Digest, type EngineStepResult } from "@circulusd/protocol-types";
import { SessionCell, sessionCellName } from "../src/host/index.ts";
import { HOST_RPC_CONTRACTS, type HostRpcOperation, type HostRpcResponse } from "../src/host/rpc.ts";
import { sessionAdmissionHostPolicy } from "../src/host/admission.ts";
import {
  applySessionCommand, createSessionState, effectRequestDigest, turnInputDigest, SESSION_DISPATCH_START_GRACE_MS,
  type SessionAggregateState, type SessionBrokerAbortReceipt, type SessionBrokerDispatchPermit,
  type SessionBrokerEngineGrant, type SessionBrokerLeaseRenewal, type SessionBrokerPreparationPermit, type SessionBrokerRequest,
  type SessionBrokerSnapshot, type SessionBrokerStepReceipt, type SessionBrokerTurn,
} from "../src/session/index.ts";
import { RestartableDurableStorage } from "./support/restartable-durable-storage.ts";

const d = (value: string): Digest => `sha256:${value.repeat(64)}`;
const authority = { tenantId: "tenant", workspaceId: "workspace", sessionId: "session", actorSubjectId: "user", expectedAuthorizationGeneration: 6 };
const brokerPolicy = { engineStepLimits: { maximumEvents: 1, maximumEphemeralBytes: 65_536, maximumWallClockMs: 5_000 }, preparationTTLms: 20_000 };
const TTL = 300_000;
const MINUTE = 60_000;
const START = 1_000;

async function fixture(admissionPolicy: unknown = { turnLeaseTTLms: TTL }) {
  const storage = new RestartableDurableStorage();
  let now = START;
  const id = (name: string) => ({ toString: () => name, equals: (other: unknown) => String(other) === name });
  const create = () => new SessionCell({ storage, id: id(sessionCellName("tenant", "session")) } as never,
    { SESSION_CELL: { idFromName: id }, CIRCULUSD_STATE_BROKER_POLICY: brokerPolicy,
      ...(admissionPolicy === null ? {} : { CIRCULUSD_STATE_ADMISSION_POLICY: admissionPolicy }) } as never, () => now);
  let cell = create();
  async function rpc<Result>(operation: HostRpcOperation, payload: unknown, invoke: (request: unknown) => Promise<HostRpcResponse<Result>>) {
    const response = await invoke({ protocol: "circulus.v1alpha1", major: 1, minor: 0, schemaDigest: HOST_RPC_CONTRACTS[operation].schemaDigest,
      requestId: "lease-test", payload });
    if (!response.payload.ok) throw Object.assign(new Error(response.payload.error.message), { code: response.payload.error.code });
    return response.payload.result as Result;
  }
  const call = <Result>(request: SessionBrokerRequest) => rpc("session.execute", { authority, ...request }, (value) => cell.brokerSession(value)) as Promise<Result>;
  const read = () => call<SessionBrokerTurn>({ operation: "read-turn", body: {} });
  const control = { serviceBinding: "state", tenantId: "tenant", actorUserId: "user", subjectKind: "session", subjectId: "session",
    roles: ["user"], permissions: ["session.read"], authorizationGeneration: 6, currentAuthorizationGeneration: 6, issuedAt: 0, expiresAt: Number.MAX_SAFE_INTEGER };
  const state = () => rpc<SessionAggregateState>("session.read", { authority: control, now }, (request) => cell.readSession(request));
  const executeRaw = (command: unknown) => rpc("session.execute", command, (request) => cell.executeSessionCommand(request));
  function snapshot(turn: SessionBrokerTurn): SessionBrokerSnapshot {
    return { turnId: turn.turnId!, eventSequence: turn.eventSequence, checkpointDigest: turn.checkpointDigest!, fence: turn.fence,
      activeEffect: turn.activeEffect === null ? null : { effectId: turn.activeEffect.effectId, invocationId: turn.activeEffect.invocationId,
        requestDigest: turn.activeEffect.requestDigest, phase: turn.activeEffect.phase, dispatchAttempt: turn.activeEffect.dispatchAttempt } };
  }
  async function checkpoint(turnId: string, turn?: SessionBrokerTurn): Promise<AgentCheckpoint> {
    const payloadBytes = encodeCanonicalCbor({ sequence: turn === undefined ? 0 : turn.checkpoint!.checkpointSequence + 1 });
    const base = { engineKind: "low-level" as const, adapterAbiVersion: 1, checkpointSchemaVersion: 1, runtimeRevisionDigest: d("1"),
      sessionId: "session", turnId, payloadEncoding: "canonical-cbor" as const, payloadBytes, payloadDigest: await digestBytes(payloadBytes) };
    return turn === undefined ? { ...base, kind: "genesis", checkpointSequence: 0, predecessorDigest: null } :
      { ...base, kind: "engine", checkpointSequence: turn.checkpoint!.checkpointSequence + 1, predecessorDigest: turn.checkpointDigest! };
  }
  await rpc("session.initialize", { sessionId: "session", tenantId: "tenant", userId: "user", workspaceId: "workspace",
    runtimeRevisionDigest: d("1"), policySnapshotDigest: d("2"), emergencyOverlayDigest: d("3"), engineKind: "low-level", adapterAbiVersion: 1,
    checkpointSchemaVersion: 1, placementGeneration: 4, sandboxGeneration: 5, authorizationGeneration: 6 }, (request) => cell.initializeSession(request));
  let admitted = 0;
  // Each admission carries the plan-time lease, now + TTL, exactly as planned.
  async function admit(turnId: string, leaseExpiresAt = now + TTL) {
    const turn = await read();
    admitted += 1;
    return executeRaw({ kind: "enqueue_turn", commandId: `admit-${turnId}`, expectedEventSequence: turn.eventSequence, transactionTime: now, turnId,
      input: { prompt: turnId }, inputDigest: await turnInputDigest({ prompt: turnId }), genesisCheckpoint: await checkpoint(turnId),
      turnLeaseGeneration: 10 + admitted, leaseExpiresAt,
      publicAdmission: { tenantId: "tenant", actorSubjectId: "user", authorizationGeneration: 6, idempotencyKeyDigest: await digestBytes(encodeCanonicalCbor(`key-${admitted}`)), requestDigest: d("5") } });
  }
  async function acquire(operationKey: string) {
    return call<SessionBrokerEngineGrant>({ operation: "acquire-step", body: { snapshot: snapshot(await read()), operationKey,
      nowUnixMs: now, budget: { maximumEvents: 1, maximumEphemeralBytes: 1024, maximumWallClockMs: 1_000 } } });
  }
  async function commit(grant: SessionBrokerEngineGrant, step: EngineStepResult, operationKey: string) {
    return call<SessionBrokerStepReceipt>({ operation: "commit-step", body: { snapshot: snapshot(await read()), operationKey,
      requestDigest: d("6"), permitOpaque: grant.opaque, nowUnixMs: now, step } });
  }
  async function complete(operationKey: string) {
    const turn = await read();
    const grant = await acquire(`${operationKey}-acquire`);
    return commit(grant, { kind: "turn_complete", checkpoint: await checkpoint(turn.turnId!, turn), result: { done: turn.turnId } }, operationKey);
  }
  async function renew(operationKey: string, fence?: SessionBrokerTurn["fence"], turnId?: string) {
    const turn = await read();
    return call<SessionBrokerLeaseRenewal>({ operation: "renew-lease", body: { turnId: turnId ?? turn.turnId!, fence: fence ?? turn.fence,
      operationKey, nowUnixMs: now } });
  }
  const abort = (turnId: string, operationKey: string, abortReason = "user-cancel") =>
    call<SessionBrokerAbortReceipt>({ operation: "request-abort", body: { turnId, operationKey, abortReason } });
  const finalize = (turnId: string, operationKey: string) =>
    call<SessionBrokerAbortReceipt>({ operation: "finalize-abort", body: { turnId, operationKey } });
  async function prepare(replayPolicy: "safe" | "idempotency-key" | "confirm" | "never" = "safe") {
    const turn = await read();
    const grant = await acquire("prepare-acquire");
    const request = { service: "workspace" as const, operation: "workspace.commit", replayPolicy, payload: { content: "durable" } };
    const step: EngineStepResult = { kind: "effect_request", checkpoint: await checkpoint(turn.turnId!, turn),
      request: { ...request, requestDigest: await effectRequestDigest(request) } };
    return commit(grant, step, "prepare-commit");
  }
  return { call, read, state, executeRaw, snapshot, checkpoint, admit, acquire, commit, complete, renew, abort, finalize, prepare, storage,
    restart: () => { cell = create(); }, advance: (elapsed: number) => { now += elapsed; }, now: () => now };
}

describe("trusted turn lease policy", () => {
  it("defaults maxTurnWallClock to two hours and requires it to exceed the lease TTL", () => {
    expect(sessionAdmissionHostPolicy({ turnLeaseTTLms: TTL })).toEqual({ turnLeaseTTLms: TTL, maxTurnWallClockMs: 2 * 60 * MINUTE });
    expect(sessionAdmissionHostPolicy(JSON.stringify({ turnLeaseTTLms: TTL, maxTurnWallClockMs: 10 * MINUTE })))
      .toEqual({ turnLeaseTTLms: TTL, maxTurnWallClockMs: 10 * MINUTE });
    for (const invalid of [{ turnLeaseTTLms: TTL, maxTurnWallClockMs: TTL }, { turnLeaseTTLms: TTL, maxTurnWallClockMs: 25 * 60 * MINUTE },
      { turnLeaseTTLms: TTL, maxTurnWallClockMs: "2h" }, { turnLeaseTTLms: TTL + 1 }, { turnLeaseTTLms: TTL, extra: 1 }]) {
      expect(() => sessionAdmissionHostPolicy(invalid)).toThrow(expect.objectContaining({ code: "FAILED_PRECONDITION" }));
    }
  });
});

describe("Session turn lease renewal", () => {
  it("keeps a turn running past one lease TTL by renewing it, without moving its fence or event sequence", async () => {
    const f = await fixture();
    await f.admit("turn");
    const admitted = await f.read();
    expect(admitted.leaseExpiresAt).toBe(START + TTL);
    // An engine grant issued before a renewal stays valid across it.
    const grant = await f.acquire("step-1");
    f.advance(500);
    const renewal = await f.renew("renew-1");
    expect(renewal).toMatchObject({ turnId: "turn", fence: admitted.fence, leaseExpiresAt: f.now() + TTL,
      wallClockDeadline: START + 2 * 60 * MINUTE, eventSequence: admitted.eventSequence, durable: true });
    const renewed = await f.read();
    expect(renewed).toMatchObject({ leaseExpiresAt: f.now() + TTL, eventSequence: admitted.eventSequence, fence: admitted.fence });
    await f.commit(grant, { kind: "checkpoint", checkpoint: await f.checkpoint("turn", await f.read()) }, "commit-1");
    f.advance(4 * MINUTE);
    await f.renew("renew-2");
    // Past the admitted lease (5 minutes) the turn still acquires work.
    f.advance(2 * MINUTE);
    expect(f.now()).toBeGreaterThan(START + TTL);
    await f.complete("complete");
    expect((await f.state()).terminalTurns.at(-1)).toMatchObject({ turnId: "turn", status: "completed" });
  });

  it("grants a directly activated turn the trusted policy's lease, whatever lease its admission names", async () => {
    const f = await fixture({ turnLeaseTTLms: MINUTE });
    // The admission names 100 minutes; the policy TTL is one minute.
    await f.admit("turn", START + 100 * MINUTE);
    expect((await f.read()).leaseExpiresAt).toBe(START + MINUTE);
    expect((await f.state()).activeTurn).toMatchObject({ leaseExpiresAt: START + MINUTE, wallClockDeadline: START + 2 * 60 * MINUTE });
    f.advance(40_000);
    expect((await f.renew("renew")).leaseExpiresAt).toBe(f.now() + MINUTE);
    f.advance(MINUTE);
    await expect(f.acquire("after-expiry")).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    // An admission lease shorter than the TTL does not shorten the grant either.
    const short = await fixture({ turnLeaseTTLms: TTL });
    await short.admit("turn", START + 1);
    expect((await short.read()).leaseExpiresAt).toBe(START + TTL);
  });

  it("fails every broker operation once the lease expires without a renewal", async () => {
    const f = await fixture();
    await f.admit("turn");
    f.advance(TTL);
    await expect(f.acquire("late")).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    await expect(f.renew("late-renew")).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    expect((await f.read()).leaseExpiresAt).toBe(START + TTL);
  });

  it("caps renewals at the turn's activation plus maxTurnWallClock and then refuses to extend", async () => {
    const f = await fixture({ turnLeaseTTLms: TTL, maxTurnWallClockMs: 12 * MINUTE });
    await f.admit("turn");
    f.advance(4 * MINUTE);
    expect((await f.renew("renew-1")).leaseExpiresAt).toBe(f.now() + TTL);
    f.advance(4 * MINUTE);
    const capped = await f.renew("renew-2");
    expect(capped).toMatchObject({ leaseExpiresAt: START + 12 * MINUTE, wallClockDeadline: START + 12 * MINUTE });
    f.advance(MINUTE);
    await expect(f.renew("renew-3")).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    expect((await f.read()).leaseExpiresAt).toBe(START + 12 * MINUTE);
    f.advance(3 * MINUTE);
    await expect(f.acquire("after-wall-clock")).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    await expect(f.renew("renew-4")).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
  });

  it("accepts a renewal only from the current lease holder's exact fence and turn", async () => {
    const f = await fixture();
    await f.admit("turn");
    const turn = await f.read();
    f.advance(MINUTE);
    for (const stale of [{ ...turn.fence, turnLeaseGeneration: turn.fence.turnLeaseGeneration - 1 },
      { ...turn.fence, placementGeneration: turn.fence.placementGeneration + 1 }]) {
      await expect(f.renew(`stale-${stale.turnLeaseGeneration}-${stale.placementGeneration}`, stale)).rejects.toMatchObject({ code: "STALE_GENERATION" });
    }
    await expect(f.renew("other-turn", turn.fence, "other")).rejects.toMatchObject({ code: "NOT_FOUND" });
    // A turn lease rotation leaves the old holder unable to renew.
    await f.executeRaw({ kind: "rotate_turn_lease", commandId: "rotate", expectedEventSequence: turn.eventSequence, turnId: "turn",
      fence: turn.fence, transactionTime: f.now(), nextTurnLeaseGeneration: turn.fence.turnLeaseGeneration + 1, nextLeaseExpiresAt: f.now() + TTL });
    await expect(f.renew("old-holder", turn.fence)).rejects.toMatchObject({ code: "STALE_GENERATION" });
    expect((await f.renew("new-holder")).fence.turnLeaseGeneration).toBe(turn.fence.turnLeaseGeneration + 1);
    // Rotation, too, stays within the wall-clock bound.
    const rotated = await f.read();
    await expect(f.executeRaw({ kind: "rotate_turn_lease", commandId: "rotate-far", expectedEventSequence: rotated.eventSequence, turnId: "turn",
      fence: rotated.fence, transactionTime: f.now(), nextTurnLeaseGeneration: rotated.fence.turnLeaseGeneration + 1,
      nextLeaseExpiresAt: START + 3 * 60 * MINUTE })).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
  });

  it("holds a lease rotation to the renewal rules: live lease, no abort, policy TTL", async () => {
    const f = await fixture();
    await f.admit("turn");
    const rotate = async (commandId: string, nextLeaseExpiresAt: number) => {
      const turn = await f.read();
      return f.executeRaw({ kind: "rotate_turn_lease", commandId, expectedEventSequence: turn.eventSequence, turnId: "turn",
        fence: turn.fence, transactionTime: f.now(), nextTurnLeaseGeneration: turn.fence.turnLeaseGeneration + 1, nextLeaseExpiresAt });
    };
    const before = await f.state();
    // Longer than one TTL from trusted time, although within the wall clock.
    await expect(rotate("rotate-long", f.now() + TTL + 1)).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    await expect(rotate("rotate-max", Number.MAX_SAFE_INTEGER)).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    await rotate("rotate-ttl", f.now() + TTL);
    // An expired lease is not revived.
    f.advance(TTL + 60 * MINUTE);
    await expect(rotate("rotate-expired", f.now() + MINUTE)).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    const g = await fixture();
    await g.admit("turn");
    await g.prepare();
    await g.abort("turn", "abort");
    const aborting = await g.read();
    await expect(g.executeRaw({ kind: "rotate_turn_lease", commandId: "rotate-aborting", expectedEventSequence: aborting.eventSequence, turnId: "turn",
      fence: aborting.fence, transactionTime: g.now(), nextTurnLeaseGeneration: aborting.fence.turnLeaseGeneration + 1,
      nextLeaseExpiresAt: g.now() + MINUTE })).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    expect((await f.state()).eventSequence).toBe(before.eventSequence + 1);
  });

  it("replays a renewal's original receipt for the same operation key and rejects the key with another fence", async () => {
    const f = await fixture();
    await f.admit("turn");
    const turn = await f.read();
    f.advance(MINUTE);
    const first = await f.renew("renew");
    const durable = f.storage.durableRevision;
    f.advance(MINUTE);
    expect(await f.renew("renew")).toEqual(first);
    expect(f.storage.durableRevision).toBe(durable);
    expect((await f.read()).leaseExpiresAt).toBe(first.leaseExpiresAt);
    await expect(f.renew("renew", { ...turn.fence, sandboxGeneration: 99 })).rejects.toMatchObject({ code: "IDEMPOTENCY_CONFLICT" });
    expect((await f.renew("renew-again")).leaseExpiresAt).toBe(f.now() + TTL);
  });

  it("accepts renewals that cannot extend the lease, each under its own operation key", async () => {
    const f = await fixture();
    await f.admit("turn");
    f.advance(3 * MINUTE);
    const first = await f.renew("renew-1");
    expect(first.leaseExpiresAt).toBe(f.now() + TTL);
    // The same trusted millisecond: the result equals the first receipt's.
    const sameInstant = await f.renew("renew-2");
    expect(sameInstant).toEqual(first);
    // The owner's clock is stepped back: now + TTL stays below the stored expiry.
    f.advance(-2 * MINUTE);
    for (const operationKey of ["renew-3", "renew-4"]) {
      expect(await f.renew(operationKey)).toEqual(first);
      f.advance(10_000);
    }
    expect((await f.read()).leaseExpiresAt).toBe(first.leaseExpiresAt);
    // Every key keeps its own replayable receipt, and the turn keeps working.
    const durable = f.storage.durableRevision;
    for (const operationKey of ["renew-1", "renew-2", "renew-3", "renew-4"]) expect(await f.renew(operationKey)).toEqual(first);
    expect(f.storage.durableRevision).toBe(durable);
    await f.complete("complete");
    // Once the clock passes the stored expiry minus the TTL, a renewal extends again.
    await f.admit("next");
    f.advance(4 * MINUTE);
    expect((await f.renew("renew-next")).leaseExpiresAt).toBe(f.now() + TTL);
  });

  it("refuses to renew a turn activated before the trusted policy recorded a wall-clock bound", async () => {
    const f = await fixture(null);
    await f.admit("turn");
    await expect(f.renew("renew")).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
  });

  it("lets a renewed lease reach attempt+1 of a claimed safe effect after the start grace", async () => {
    const f = await fixture();
    await f.admit("turn");
    const prepared = await f.prepare("safe");
    const effect = (await f.read()).activeEffect!;
    const key = { turnId: "turn", effectId: effect.effectId, invocationId: effect.invocationId, requestDigest: effect.requestDigest };
    const dispatch = await f.call<SessionBrokerDispatchPermit>({ operation: "dispatch", body: { snapshot: f.snapshot(await f.read()), key,
      operationKey: "dispatch", operationDigest: d("7"), preparationOpaque: prepared.preparation!.opaque, providerRequestId: null,
      providerRouteDigest: d("8"), nowUnixMs: f.now(), deadlineUnixMs: prepared.preparation!.deadline } });
    await f.call({ operation: "claim-start", body: { snapshot: f.snapshot(await f.read()), key, dispatchOpaque: dispatch.opaque,
      commandDigest: d("9"), nowUnixMs: f.now() } });
    for (let renewal = 0; f.now() < dispatch.deadline + SESSION_DISPATCH_START_GRACE_MS; renewal += 1) {
      f.advance(4 * MINUTE);
      await f.renew(`renew-${renewal}`);
    }
    const retry = await f.call<SessionBrokerPreparationPermit>({ operation: "prepare-retry", body: { snapshot: f.snapshot(await f.read()), key,
      operationKey: "retry", operationDigest: d("a"), nowUnixMs: f.now(), deadlineUnixMs: f.now() + 10_000, userConfirmed: false } });
    expect(retry.dispatchAttempt).toBe(2);
  });
});

describe("queued turn lease and cancellation", () => {
  it("grants a queued turn its lease at activation even when the turn before it outlived one TTL", async () => {
    const f = await fixture();
    await f.admit("first");
    await f.admit("second");
    for (let renewal = 0; renewal < 3; renewal += 1) {
      f.advance(4 * MINUTE);
      await f.renew(`renew-${renewal}`);
    }
    expect(f.now()).toBeGreaterThan(START + TTL);
    await f.complete("complete-first");
    const promoted = await f.read();
    expect(promoted).toMatchObject({ turnId: "second", active: true, leaseExpiresAt: f.now() + TTL });
    const state = await f.state();
    expect(state.activeTurn!.wallClockDeadline).toBe(f.now() + 2 * 60 * MINUTE);
    expect(state.terminalTurns.map((turn) => [turn.turnId, turn.status])).toEqual([["first", "completed"]]);
    await f.complete("complete-second");
    expect((await f.state()).terminalTurns.at(-1)).toMatchObject({ turnId: "second", status: "completed" });
  });

  it("cancels a queued turn, which promotion then skips as aborted with its first reason", async () => {
    const f = await fixture();
    await f.admit("first");
    await f.admit("second");
    await f.admit("third");
    const cancelled = await f.abort("second", "cancel-second", "user-cancel");
    expect(cancelled).toMatchObject({ turnId: "second", status: "queued", durable: true });
    expect(await f.abort("second", "cancel-second", "user-cancel")).toEqual(cancelled);
    // Another key answers with the existing status and keeps the first reason.
    expect(await f.abort("second", "cancel-second-again", "other")).toEqual({ ...cancelled, eventSequence: (await f.read()).eventSequence });
    expect(await f.abort("second", "cancel-second-third", "other")).toMatchObject({ turnId: "second", status: "queued" });
    await expect(f.abort("missing", "cancel-missing")).rejects.toMatchObject({ code: "NOT_FOUND" });
    // A cancelled queued turn keeps its FIFO slot until the head finishes.
    expect((await f.state()).queuedTurns.map((turn) => [turn.turnId, turn.cancelReason ?? null])).toEqual([["second", "user-cancel"], ["third", null]]);
    await f.complete("complete-first");
    expect((await f.read()).turnId).toBe("third");
    const state = await f.state();
    expect(state.terminalTurns.map((turn) => [turn.turnId, turn.status, turn.abortReason])).toEqual([
      ["first", "completed", null], ["second", "aborted", "user-cancel"]]);
    expect(state.publicEvents.filter((event) => event.turnId === "second").map((event) => event.type)).toEqual(["turn.accepted", "turn.aborted"]);
  });
});

describe("queue commands and the active turn's grants", () => {
  it("recovers a lost engine grant from the latest snapshot after queue changes and restart", async () => {
    const f = await fixture();
    await f.admit("active");
    f.storage.injectCrashOnce("after-commit-before-result");
    await expect(f.acquire("lost-grant")).rejects.toMatchObject({ code: "INTERNAL_ERROR" });
    const original = (await f.state()).broker!.engineGrant!;
    await f.admit("queued");
    await f.abort("queued", "cancel-queued");
    f.advance(100);
    f.restart();
    const snapshot = f.snapshot(await f.read());
    const revision = f.storage.durableRevision;
    const body = { operationKey: "lost-grant", snapshot, budget: original.budget, nowUnixMs: f.now() };
    await expect(f.call({ operation: "acquire-step", body: { ...body, budget: { ...body.budget, maximumEphemeralBytes: 2048 } } }))
      .rejects.toMatchObject({ code: "IDEMPOTENCY_CONFLICT" });
    await expect(f.call({ operation: "acquire-step", body: { ...body, snapshot: { ...snapshot, checkpointDigest: d("a") } } }))
      .rejects.toMatchObject({ code: "CONFLICT" });
    await expect(f.call({ operation: "acquire-step", body: { ...body, snapshot: { ...snapshot, fence: { ...snapshot.fence, turnLeaseGeneration: 1 } } } }))
      .rejects.toMatchObject({ code: "STALE_GENERATION" });
    const resumed = await f.acquire("lost-grant");
    expect(resumed).toEqual({ ...original, expectedEventSequence: snapshot.eventSequence });
    expect(await f.acquire("lost-grant")).toEqual(resumed);
    expect(f.storage.durableRevision).toBe(revision);
    const step = { kind: "checkpoint" as const, checkpoint: await f.checkpoint("active", await f.read()) };
    await f.commit(resumed, step, "resume-commit");
    await expect(f.acquire("lost-grant")).rejects.toMatchObject({ code: "IDEMPOTENCY_CONFLICT" });
    await expect(f.commit(resumed, step, "commit-again")).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    expect((await f.read()).checkpoint!.checkpointSequence).toBe(1);
  });

  it("never extends an engine grant during queue replay", async () => {
    const f = await fixture();
    await f.admit("active");
    const grant = await f.acquire("expires");
    await f.admit("queued");
    f.advance(grant.deadline - f.now());
    f.restart();
    await expect(f.acquire("expires")).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    expect((await f.acquire("new-key")).opaque).not.toEqual(grant.opaque);
  });

  it("recovers a lost retry with only the current snapshot after queue changes and restart", async () => {
    const f = await fixture();
    await f.admit("turn");
    const prepared = await f.prepare("safe");
    const effect = (await f.read()).activeEffect!;
    const key = { turnId: "turn", effectId: effect.effectId, invocationId: effect.invocationId, requestDigest: effect.requestDigest };
    const dispatch = async (operationKey: string, permit: SessionBrokerPreparationPermit) =>
      f.call<SessionBrokerDispatchPermit>({ operation: "dispatch", body: { snapshot: f.snapshot(await f.read()), key, operationKey,
        operationDigest: d("7"), preparationOpaque: permit.opaque, providerRequestId: null, providerRouteDigest: d("8"),
        nowUnixMs: f.now(), deadlineUnixMs: permit.deadline } });
    await dispatch("first", prepared.preparation!);
    const reserve = async (deadlineUnixMs = START + MINUTE) =>
      f.call<SessionBrokerPreparationPermit>({ operation: "prepare-retry", body: { snapshot: f.snapshot(await f.read()), key,
        operationKey: "retry:prepare", operationDigest: d("9"), nowUnixMs: f.now(), deadlineUnixMs, userConfirmed: false } });
    f.storage.injectCrashOnce("after-commit-before-result");
    await expect(reserve()).rejects.toMatchObject({ code: "INTERNAL_ERROR" });
    const original = (await f.read()).preparation!;
    // The first queue events have left the hot receipt window by restart.
    for (let index = 0; index < 18; index += 1) {
      await f.admit(`queued-${index}`);
      await f.abort(`queued-${index}`, `cancel-queued-${index}`);
    }
    expect((await f.state()).history!.commandThrough).toBeGreaterThan(original.eventSequence);
    f.advance(100);
    f.restart();
    const revision = f.storage.durableRevision;
    await expect(reserve(START + MINUTE + 1)).rejects.toMatchObject({ code: "IDEMPOTENCY_CONFLICT" });
    const restored = await reserve();
    expect(restored).toEqual(original);
    expect(f.storage.durableRevision).toBe(revision);
    const sent = await dispatch("retry", restored);
    expect(sent.dispatchAttempt).toBe(2);
    expect(await dispatch("retry", restored)).toEqual(sent);
    await expect(dispatch("another-key", restored)).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    expect((await f.read()).activeEffect!.dispatchAttempt).toBe(2);
  }, 90_000);

  it("keeps the active turn's engine grant when another turn is queued or a queued turn is cancelled", async () => {
    const f = await fixture();
    await f.admit("active");
    const first = await f.acquire("step-1");
    await f.admit("queued");
    await f.commit(first, { kind: "checkpoint", checkpoint: await f.checkpoint("active", await f.read()) }, "commit-1");
    const second = await f.acquire("step-2");
    expect((await f.abort("queued", "cancel-queued")).status).toBe("queued");
    await f.commit(second, { kind: "checkpoint", checkpoint: await f.checkpoint("active", await f.read()) }, "commit-2");
    expect((await f.read()).checkpoint!.checkpointSequence).toBe(2);
    // A change to the active turn itself still ends its grant.
    const third = await f.acquire("step-3");
    const turn = await f.read();
    await f.executeRaw({ kind: "rotate_turn_lease", commandId: "rotate", expectedEventSequence: turn.eventSequence, turnId: "active",
      fence: turn.fence, transactionTime: f.now(), nextTurnLeaseGeneration: turn.fence.turnLeaseGeneration + 1, nextLeaseExpiresAt: f.now() + TTL });
    await expect(f.commit(third, { kind: "checkpoint", checkpoint: await f.checkpoint("active", await f.read()) }, "commit-3"))
      .rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
  });

  it("dispatches a reserved retry after a queue command and replaces a reservation another command superseded", async () => {
    const f = await fixture();
    await f.admit("turn");
    const prepared = await f.prepare("safe");
    const effect = (await f.read()).activeEffect!;
    const key = { turnId: "turn", effectId: effect.effectId, invocationId: effect.invocationId, requestDigest: effect.requestDigest };
    const dispatch = await f.call<SessionBrokerDispatchPermit>({ operation: "dispatch", body: { snapshot: f.snapshot(await f.read()), key,
      operationKey: "dispatch", operationDigest: d("7"), preparationOpaque: prepared.preparation!.opaque, providerRequestId: null,
      providerRouteDigest: d("8"), nowUnixMs: f.now(), deadlineUnixMs: prepared.preparation!.deadline } });
    await f.call({ operation: "claim-start", body: { snapshot: f.snapshot(await f.read()), key, dispatchOpaque: dispatch.opaque,
      commandDigest: d("9"), nowUnixMs: f.now() } });
    for (let renewal = 0; f.now() < dispatch.deadline + SESSION_DISPATCH_START_GRACE_MS; renewal += 1) {
      f.advance(4 * MINUTE);
      await f.renew(`renew-${renewal}`);
    }
    const reserve = async (operationKey: string) => {
      const source = await f.read();
      return { source, permit: await f.call<SessionBrokerPreparationPermit>({ operation: "prepare-retry", body: { snapshot: f.snapshot(source), key,
        operationKey, operationDigest: d("a"), nowUnixMs: f.now(), deadlineUnixMs: f.now() + 4 * MINUTE, userConfirmed: false } }) };
    };
    const redispatch = (operationKey: string, reserved: Awaited<ReturnType<typeof reserve>>) =>
      f.call<SessionBrokerDispatchPermit>({ operation: "dispatch", body: { snapshot: f.snapshot(reserved.source), key, operationKey,
        operationDigest: d("b"), preparationOpaque: reserved.permit.opaque, providerRequestId: null, providerRouteDigest: d("8"),
        nowUnixMs: f.now(), deadlineUnixMs: reserved.permit.deadline } });
    // Another command that is not a queue command supersedes the reservation.
    const superseded = await reserve("retry-1");
    await f.executeRaw({ kind: "stage_runtime_revision", commandId: "stage", expectedEventSequence: (await f.read()).eventSequence, candidateRevision: d("c") });
    expect((await f.read()).preparation).toBeNull();
    await expect(redispatch("dispatch-superseded", superseded)).rejects.toMatchObject({ code: "CONFLICT" });
    // It is replaced at once, long before its four-minute deadline.
    await f.executeRaw({ kind: "discard_runtime_candidate", commandId: "discard", expectedEventSequence: (await f.read()).eventSequence,
      expectedCandidateRevision: d("c"), failureReceiptDigest: d("e") });
    const reserved = await reserve("retry-2");
    expect(reserved.permit.dispatchAttempt).toBe(2);
    // Queueing and cancelling another turn does not supersede it.
    await f.admit("queued");
    await f.abort("queued", "cancel-queued");
    expect((await redispatch("dispatch-2", reserved)).dispatchAttempt).toBe(2);
    expect((await f.read()).activeEffect).toMatchObject({ phase: "dispatched", dispatchAttempt: 2 });
  });
});


describe("active turn progress with a full queue", () => {
  it("keeps the capacity the active turn needs for engine steps and effects when the queue is full", async () => {
    const f = await fixture();
    await f.admit("active");
    let queued = 0;
    for (;; queued += 1) {
      const before = await f.state();
      try {
        await f.admit(`queued-${queued}`);
      } catch (error) {
        expect(error).toMatchObject({ code: "FAILED_PRECONDITION" });
        expect(await f.state()).toEqual(before);
        break;
      }
    }
    expect(queued).toBeGreaterThan(30);
    // Enough engine steps and effects to fill every hot history window.
    for (let step = 0; step < 48; step += 1) {
      const turn = await f.read();
      const grant = await f.acquire(`acquire-${step}`);
      if (step % 6 !== 5) {
        await f.commit(grant, { kind: "checkpoint", checkpoint: await f.checkpoint("active", turn) }, `commit-${step}`);
        continue;
      }
      const request = { service: "workspace" as const, operation: "workspace.commit", replayPolicy: "safe" as const, payload: { step } };
      const committed = await f.commit(grant, { kind: "effect_request", checkpoint: await f.checkpoint("active", turn),
        request: { ...request, requestDigest: await effectRequestDigest(request) } }, `commit-${step}`);
      const effect = (await f.read()).activeEffect!;
      const key = { turnId: "active", effectId: effect.effectId, invocationId: effect.invocationId, requestDigest: effect.requestDigest };
      const dispatch = await f.call<SessionBrokerDispatchPermit>({ operation: "dispatch", body: { snapshot: f.snapshot(await f.read()), key,
        operationKey: `dispatch-${step}`, operationDigest: d("7"), preparationOpaque: committed.preparation!.opaque, providerRequestId: null,
        providerRouteDigest: d("8"), nowUnixMs: f.now(), deadlineUnixMs: committed.preparation!.deadline } });
      await f.call({ operation: "claim-start", body: { snapshot: f.snapshot(await f.read()), key, dispatchOpaque: dispatch.opaque,
        commandDigest: d("9"), nowUnixMs: f.now() } });
      await f.call({ operation: "confirm", body: { snapshot: f.snapshot(await f.read()), key, operationKey: `confirm-${step}`, operationDigest: d("a"),
        dispatchAttempt: 1, providerRequestId: null, providerRouteDigest: d("8"), externalCommitId: `commit-${step}`, resultRef: `result-${step}` } });
      await f.call({ operation: "settle", body: { snapshot: f.snapshot(await f.read()), key, operationKey: `settle-${step}`, operationDigest: d("b"),
        dispatchAttempt: 1, externalCommitId: `commit-${step}`, resultRef: `result-${step}`, error: null, settlement: { kind: "success", result: { step } } } });
    }
    await f.complete("complete-active");
    expect((await f.state()).terminalTurns.at(-1)).toMatchObject({ turnId: "active", status: "completed" });
    expect((await f.read()).turnId).toBe("queued-0");
  }, 120_000);
});

describe("broker abort entrypoints", () => {
  it("aborts an idle active turn at once and promotes the next queued turn with a fresh lease", async () => {
    const f = await fixture();
    await f.admit("first");
    await f.admit("second");
    f.advance(4 * MINUTE + 59_000);
    const aborted = await f.abort("first", "abort-first");
    expect(aborted).toMatchObject({ turnId: "first", status: "aborted" });
    expect(await f.read()).toMatchObject({ turnId: "second", leaseExpiresAt: f.now() + TTL });
    await expect(f.abort("first", "abort-first-again")).rejects.toMatchObject({ code: "NOT_FOUND" });
    await expect(f.finalize("first", "finalize-first")).rejects.toMatchObject({ code: "NOT_FOUND" });
  });

  it("records an abort over an active effect, keeps its first reason, and finalizes after recovery settles it", async () => {
    const f = await fixture();
    await f.admit("turn");
    await f.prepare("safe");
    const requested = await f.abort("turn", "abort", "first-reason");
    expect(requested).toMatchObject({ turnId: "turn", status: "active" });
    const durable = f.storage.durableRevision;
    expect(await f.abort("turn", "abort", "first-reason")).toEqual(requested);
    expect(f.storage.durableRevision).toBe(durable);
    await expect(f.abort("turn", "abort", "changed")).rejects.toMatchObject({ code: "IDEMPOTENCY_CONFLICT" });
    // Another key answers with the existing status and changes nothing.
    const sequence = (await f.read()).eventSequence;
    for (const operationKey of ["abort-again", "abort-third"]) {
      expect(await f.abort("turn", operationKey, "second-reason")).toEqual({ ...requested, eventSequence: sequence });
    }
    expect(await f.abort("turn", "abort-again", "second-reason")).toEqual({ ...requested, eventSequence: sequence });
    await expect(f.abort("turn", "abort-again", "third-reason")).rejects.toMatchObject({ code: "IDEMPOTENCY_CONFLICT" });
    expect((await f.read()).eventSequence).toBe(sequence);
    expect((await f.state()).activeTurn!.abortReason).toBe("first-reason");
    // The prepared effect is still outstanding.
    await expect(f.finalize("turn", "finalize-early")).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    const effect = (await f.read()).activeEffect!;
    await f.call({ operation: "settle-recovery", body: { snapshot: f.snapshot(await f.read()),
      key: { turnId: "turn", effectId: effect.effectId, invocationId: effect.invocationId, requestDigest: effect.requestDigest },
      operationKey: "interrupt", operationDigest: d("c"), kind: "interrupted_unknown",
      error: { code: 1, reason: "ABORTED", message: "aborted", retryable: false, retryAfterMs: 0, metadata: {}, requestId: null } } });
    const finalized = await f.finalize("turn", "finalize");
    expect(finalized).toMatchObject({ turnId: "turn", status: "aborted" });
    expect(await f.finalize("turn", "finalize")).toEqual(finalized);
    expect((await f.state()).terminalTurns.at(-1)).toMatchObject({ turnId: "turn", status: "aborted", abortReason: "first-reason" });
  });

  it("rejects malformed turn-control bodies before any transition", async () => {
    const f = await fixture();
    await f.admit("turn");
    const turn = await f.read();
    for (const request of [
      { operation: "renew-lease", body: { turnId: "turn", fence: turn.fence, operationKey: "k" } },
      { operation: "renew-lease", body: { turnId: "turn", fence: { ...turn.fence, extra: 1 }, operationKey: "k", nowUnixMs: f.now() } },
      { operation: "request-abort", body: { turnId: "turn", operationKey: "k", abortReason: "" } },
      { operation: "request-abort", body: { turnId: "turn", operationKey: "k", reason: "x" } },
      { operation: "finalize-abort", body: { turnId: "", operationKey: "k" } },
    ]) {
      await expect(f.call(request as never)).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    }
    expect((await f.read()).eventSequence).toBe(turn.eventSequence);
  });
});

describe("aggregate queued turn activation", () => {
  it("activates a queued turn whose admission lease expired only when the host supplies the lease policy", async () => {
    const payloadBytes = encodeCanonicalCbor({ sequence: 0 });
    const genesis = async (turnId: string): Promise<AgentCheckpoint> => ({ engineKind: "low-level", adapterAbiVersion: 1, checkpointSchemaVersion: 1,
      runtimeRevisionDigest: d("1"), sessionId: "session", turnId, payloadEncoding: "canonical-cbor", payloadBytes,
      payloadDigest: await digestBytes(payloadBytes), kind: "genesis", checkpointSequence: 0, predecessorDigest: null });
    let state = createSessionState({ sessionId: "session", tenantId: "tenant", userId: "user", workspaceId: "workspace",
      runtimeRevisionDigest: d("1"), policySnapshotDigest: d("2"), emergencyOverlayDigest: d("3"), engineKind: "low-level", adapterAbiVersion: 1,
      checkpointSchemaVersion: 1, placementGeneration: 4, sandboxGeneration: 5, authorizationGeneration: 6 });
    for (const [index, turnId] of ["first", "second"].entries()) {
      state = (await applySessionCommand(state, { kind: "enqueue_turn", commandId: `admit-${turnId}`, expectedEventSequence: state.eventSequence,
        transactionTime: START, turnId, input: { prompt: turnId }, inputDigest: await turnInputDigest({ prompt: turnId }),
        genesisCheckpoint: await genesis(turnId), turnLeaseGeneration: 10 + index, leaseExpiresAt: START + TTL }, { transactionTime: START })).state;
    }
    const abortFirst = { kind: "request_abort", commandId: "abort", expectedEventSequence: state.eventSequence, turnId: "first",
      fence: { turnLeaseGeneration: 10, placementGeneration: 4, sandboxGeneration: 5, authorizationGeneration: 6 },
      transactionTime: START + TTL, reason: "stop" } as const;
    const legacy = await applySessionCommand(state, abortFirst, { transactionTime: START + TTL });
    expect(legacy.state.activeTurn).toBeNull();
    expect(legacy.state.terminalTurns.at(-1)).toMatchObject({ turnId: "second", abortReason: "turn lease expired before activation" });
    const granted = await applySessionCommand(state, abortFirst,
      { transactionTime: START + TTL, turnLeasePolicy: { turnLeaseTTLms: TTL, maxTurnWallClockMs: 60 * MINUTE } });
    expect(granted.state.activeTurn).toMatchObject({ turnId: "second", leaseExpiresAt: START + 2 * TTL, wallClockDeadline: START + TTL + 60 * MINUTE });
  });
});
