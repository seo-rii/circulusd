import { describe, expect, it } from "vitest";
import { PI_EXECUTION_CAPACITY } from "@circulusd/protocol-types";

import {
  DEFAULT_SESSION_HOST_LIMITS, SessionHost, type BrokerBindings, type DurableAgentEvent,
} from "../../session-host/src/index.ts";
import { PiExecutionEndpoint } from "../src/execution-endpoint.ts";
import { PiExecutionProxy } from "../src/execution-proxy.ts";
import { PI_EXECUTION_MAX_REPLY_BYTES } from "../src/execution-rpc.ts";
import { LowLevelPiAgentEngine, LowLevelPiSessionHostAdapter } from "../src/index.ts";
import { genesis } from "./helpers.ts";
import { REVISION, SCOPE } from "./genesis-fixtures.ts";

const bindings = Object.fromEntries(
  ["STATE", "WORKSPACE", "MODEL", "MCP", "EXECUTOR", "ARTIFACTS", "EVENTS"].map((name) => [name, { name }]),
) as unknown as BrokerBindings;
const engineIdentity = { sessionId: SCOPE.sessionId, runtimeRevisionDigest: REVISION, adapterAbiVersion: 2, checkpointSchemaVersion: 2 } as const;
const binding = { scope: { ...SCOPE }, runtimeRevisionDigest: REVISION, artifactDigest: `sha256:${"c".repeat(64)}` as const };

// Pushes one turn result of N items through engine -> execution endpoint ->
// host proxy -> SessionHost, the path a durable boundary takes in production.
async function drive(items: number) {
  const result = { items: Array.from({ length: items }, () => 0) };
  const create = () => new LowLevelPiAgentEngine(engineIdentity,
    () => ({ async advance() { return { kind: "turn_complete", state: null, result }; } }));
  const endpoint = new PiExecutionEndpoint({ binding, createEngine: () => new LowLevelPiSessionHostAdapter(create()) });
  const proxy = new PiExecutionProxy({ binding, transport: { exchange: async (request) => endpoint.exchange(structuredClone(request)) } });
  const checkpoint = await genesis(create());
  const committed: DurableAgentEvent[] = [];
  const host = new SessionHost({
    bindings,
    loader: { get: async () => ({}) },
    verifier: { verify: async () => ({ revisionDigest: `sha256:${"0".repeat(64)}`, runtimeIdentityDigest: `sha256:${"1".repeat(64)}` }) },
  });
  const outcome = await host.startTurn(proxy, {
    turnId: checkpoint.turnId, authority: new Uint8Array([1, 2, 3]), checkpoint, maximumEvents: 4,
    ephemeralSink: { emit: async () => undefined },
    committer: { commit: async (event) => { committed.push(event); } },
  });
  return { outcome, committed };
}

describe("limit chain from the engine to SessionHost", () => {
  // 70,000 items exceeded the host's former 65,536-node cap; 120,000 exceeded
  // its former 1 MiB estimate while the execution reply budget is 2 MiB.
  it.each([70_000, 120_000])("commits a result of %i items that the engine and the proxy accept", async (items) => {
    const { outcome, committed } = await drive(items);
    expect(outcome.boundary).toMatchObject({ type: "turn_complete" });
    expect(committed).toHaveLength(1);
    expect((committed[0] as { result: { items: unknown[] } }).result.items).toHaveLength(items);
  });

  it("refuses a result beyond the execution reply budget at the proxy, before the host", async () => {
    await expect(drive(140_000)).rejects.toMatchObject({
      code: "INVALID_AGENT_EVENT", cause: { message: "Pi execution proxy is invalid or unavailable" },
    });
  });

  it("keeps each host budget at least the budget of the layer below it", () => {
    expect(DEFAULT_SESSION_HOST_LIMITS.maximumEventBytes).toBeGreaterThanOrEqual(PI_EXECUTION_MAX_REPLY_BYTES);
    // The execution RPC charges at least 16 bytes per value.
    expect(PI_EXECUTION_CAPACITY.maximumHostNodes).toBeGreaterThanOrEqual(PI_EXECUTION_MAX_REPLY_BYTES / 16);
  });
});
