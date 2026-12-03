import {
  decodeCanonicalCbor,
  type AgentCheckpoint,
  type EffectIntent,
  type NormalizedValue,
} from "@circulusd/protocol-types";
import { describe, expect, it } from "vitest";

import type { AgentEvent } from "../../session-host/src/index.ts";
import {
  LowLevelPiAgentEngine,
  LowLevelPiSessionHostAdapter,
  createOpaqueTurnAuthority,
  createPiAgentCoreFactory,
  createPiAgentCoreInitialState,
} from "../src/index.ts";
import { identity, successSettlement } from "./helpers.ts";

const MODEL = {
  id: "circulusd-test-model",
  api: "circulusd-model-gateway",
  provider: "circulusd",
  reasoning: false,
  input: ["text"],
  contextWindow: 8_192,
  maxTokens: 1_024,
} as const;
const USAGE = {
  input: 1, output: 1, cacheRead: 0, cacheWrite: 0, totalTokens: 2,
  cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
};
// Go and TypeScript both reject text with a run of more than 30 non-starters.
const UNCANONICAL = `a${"́".repeat(31)}`;

function authority() {
  return createOpaqueTurnAuthority(new Uint8Array([1, 2, 3]));
}

function piEngine(sessionId: string): LowLevelPiAgentEngine {
  return new LowLevelPiAgentEngine(
    { ...identity(sessionId), adapterAbiVersion: 2, checkpointSchemaVersion: 2 },
    createPiAgentCoreFactory({
      systemPrompt: "You are a deterministic test agent.",
      model: MODEL,
      tools: [{
        name: "echo",
        description: "Echo text",
        parameters: { type: "object", properties: { text: { type: "string" } }, required: ["text"] },
        replayPolicy: "safe",
      }],
    }),
  );
}

function assistant(content: readonly NormalizedValue[], stopReason: "stop" | "toolUse"): NormalizedValue {
  return {
    version: 1,
    message: {
      role: "assistant", content: [...content], api: MODEL.api, provider: MODEL.provider,
      model: MODEL.id, usage: USAGE, stopReason, timestamp: 1_700_000_000_001,
    },
  };
}

async function modelRequest(sessionId: string) {
  const engine = piEngine(sessionId);
  const model = await engine.step({
    authority: authority(),
    checkpoint: await engine.createGenesisCheckpoint({
      turnId: "turn_uningestable",
      input: { prompt: "hello", timestamp: 1_700_000_000_000 },
      initialCoreState: createPiAgentCoreInitialState(),
    }),
  });
  if (model.kind !== "effect_request") throw new Error("expected model request");
  return model;
}

async function toolRequest(sessionId: string) {
  const model = await modelRequest(sessionId);
  const tool = await piEngine(sessionId).step({
    authority: authority(),
    checkpoint: model.checkpoint,
    settlement: successSettlement(
      model.request.requestDigest,
      assistant([{ type: "toolCall", id: "call_a", name: "echo", arguments: { text: "a" } }], "toolUse"),
    ),
  });
  if (tool.kind !== "effect_request") throw new Error("expected tool request");
  return tool;
}

function terminalState(checkpoint: AgentCheckpoint) {
  return decodeCanonicalCbor(checkpoint.payloadBytes) as {
    readonly status: string;
    readonly terminalCode: string;
  };
}

async function expectTerminal(
  sessionId: string,
  pending: { readonly checkpoint: AgentCheckpoint; readonly request: EffectIntent },
  outcome: unknown,
) {
  const settlement = { requestDigest: pending.request.requestDigest, outcome };
  const failed = await piEngine(sessionId).step({
    authority: authority(),
    checkpoint: pending.checkpoint,
    settlement: settlement as never,
  });
  if (failed.kind !== "turn_error") throw new Error("expected a terminal error");
  expect(failed.error).toEqual({
    code: "SETTLEMENT_INVALID",
    message: "the settlement of the pending external effect cannot be ingested",
    retryable: false,
  });
  expect(failed.checkpoint.checkpointSequence).toBe(pending.checkpoint.checkpointSequence + 1);
  expect(terminalState(failed.checkpoint)).toMatchObject({
    status: "terminal",
    terminalCode: "SETTLEMENT_INVALID",
  });
  // The settlement is durable: every attempt must reach the same terminal state.
  expect(await piEngine(sessionId).step({
    authority: authority(),
    checkpoint: pending.checkpoint,
    settlement: settlement as never,
  })).toEqual(failed);
  // The engine that reported it stays usable; nothing was interrupted.
  await expect(piEngine(sessionId).step({
    authority: authority(),
    checkpoint: failed.checkpoint,
  })).rejects.toMatchObject({ code: "ENGINE_TERMINAL" });
}

describe("a settlement the engine cannot ingest", () => {
  it("ends the turn when model text has more than 30 consecutive non-starters", async () => {
    const sessionId = "session_uningestable_model";
    await expectTerminal(sessionId, await modelRequest(sessionId), {
      kind: "success",
      result: assistant([{ type: "text", text: UNCANONICAL }], "stop"),
    });
  });

  it("ends the turn when tool text has more than 30 consecutive non-starters", async () => {
    const sessionId = "session_uningestable_tool";
    await expectTerminal(sessionId, await toolRequest(sessionId), {
      kind: "success",
      result: {
        version: 1, toolCallId: "call_a", toolName: "echo",
        content: [{ type: "text", text: UNCANONICAL }], isError: false, timestamp: 1_700_000_000_002,
      },
    });
  });

  it.each([
    ["nests deeper than the canonical limit", (() => {
      let details: NormalizedValue = "leaf";
      for (let depth = 0; depth < 70; depth += 1) details = { d: details };
      return {
        kind: "success",
        result: {
          version: 1, toolCallId: "call_a", toolName: "echo", content: [], details,
          isError: false, timestamp: 1_700_000_000_002,
        },
      };
    })()],
    ["has an unknown outcome kind", { kind: "partial", result: {} }],
    ["has no outcome fields", {}],
    ["is not an object", "failed"],
  ])("ends the turn when the outcome %s", async (_name, outcome) => {
    const sessionId = "session_uningestable_shape";
    await expectTerminal(sessionId, await toolRequest(sessionId), outcome);
  });

  it("still rejects a settlement that does not name the pending effect", async () => {
    const sessionId = "session_uningestable_mismatch";
    const pending = await modelRequest(sessionId);
    const other = `sha256:${"b".repeat(64)}` as const;
    for (const outcome of [
      { kind: "success", result: assistant([{ type: "text", text: UNCANONICAL }], "stop") },
      { kind: "success", result: assistant([{ type: "text", text: "ok" }], "stop") },
    ]) {
      await expect(piEngine(sessionId).step({
        authority: authority(),
        checkpoint: pending.checkpoint,
        settlement: { requestDigest: other, outcome } as never,
      })).rejects.toMatchObject({ code: "SETTLEMENT_MISMATCH" });
    }
    for (const settlement of [
      { outcome: { kind: "success", result: {} } },
      { requestDigest: "not-a-digest", outcome: { kind: "success", result: {} } },
      { requestDigest: pending.request.requestDigest, outcome: {}, extra: 1 },
      null,
    ]) {
      await expect(piEngine(sessionId).step({
        authority: authority(),
        checkpoint: pending.checkpoint,
        settlement: settlement as never,
      })).rejects.toMatchObject({ code: "INVALID_CONTEXT" });
    }
    await expect(piEngine(sessionId).step({
      authority: authority(),
      checkpoint: pending.checkpoint,
    })).rejects.toMatchObject({ code: "SETTLEMENT_REQUIRED" });
  });

  it("reaches the SessionHost adapter as a terminal event, not a failed start", async () => {
    const sessionId = "session_uningestable_adapter";
    const pending = await toolRequest(sessionId);
    const adapter = new LowLevelPiSessionHostAdapter(piEngine(sessionId));
    const events: AgentEvent[] = [];
    for await (const event of adapter.resumeTurn({
      turnId: "turn_uningestable",
      executionId: "execution_uningestable",
      authority: new Uint8Array([1, 2, 3]),
      checkpoint: pending.checkpoint,
      settlement: {
        requestDigest: pending.request.requestDigest,
        outcome: {
          kind: "success",
          result: {
            version: 1, toolCallId: "call_a", toolName: "echo",
            content: [{ type: "text", text: UNCANONICAL }], isError: false, timestamp: 1_700_000_000_002,
          },
        },
      },
    })) {
      events.push(event);
    }
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ type: "turn_error", error: { code: "SETTLEMENT_INVALID" } });
  });
});
