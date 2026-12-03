import { describe, expect, it } from "vitest";

import {
  LowLevelPiAgentEngine,
  createOpaqueTurnAuthority,
  createPiAgentCoreFactory,
  createPiAgentCoreInitialState,
  type EffectSettlementOutcome,
} from "../src/index.ts";
import { genesis, identity, scriptedCore } from "./helpers.ts";

const encoder = new TextEncoder();

function authority() {
  return createOpaqueTurnAuthority(new Uint8Array([1, 2, 3]));
}

function piEngine(sessionId: string): LowLevelPiAgentEngine {
  return new LowLevelPiAgentEngine(
    { ...identity(sessionId), adapterAbiVersion: 2, checkpointSchemaVersion: 2 },
    createPiAgentCoreFactory({
      systemPrompt: "You are a deterministic test agent.",
      model: {
        id: "circulusd-test-model",
        api: "circulusd-model-gateway",
        provider: "circulusd",
        reasoning: false,
        input: ["text"],
        contextWindow: 8_192,
        maxTokens: 1_024,
      },
      tools: [],
    }),
  );
}

async function settleModel(sessionId: string, outcome: EffectSettlementOutcome) {
  const engine = piEngine(sessionId);
  const model = await engine.step({
    authority: authority(),
    checkpoint: await engine.createGenesisCheckpoint({
      turnId: "turn_settlement_text",
      input: { prompt: "hello", timestamp: 1_700_000_000_000 },
      initialCoreState: createPiAgentCoreInitialState(),
    }),
  });
  if (model.kind !== "effect_request") throw new Error("expected model request");
  return piEngine(sessionId).step({
    authority: authority(),
    checkpoint: model.checkpoint,
    settlement: { requestDigest: model.request.requestDigest, outcome },
  });
}

describe("free-form settlement error text", () => {
  it("ends the turn with a bounded message for a long multi-line model error", async () => {
    const providerError = `connect ECONNREFUSED 10.0.0.1:443\n    at TCPConnectWrap\n${"x".repeat(3_000)}`;
    const failed = await settleModel("session_settlement_text_long", {
      kind: "error",
      code: "MODEL_PROVIDER_FAILED",
      message: providerError,
      retryable: false,
    });
    if (failed.kind !== "turn_error") throw new Error("expected a terminal error");
    expect(failed.error.code).toBe("PI_MODEL_SETTLEMENT_FAILED");
    expect(failed.error.message).toMatch(/^connect ECONNREFUSED 10\.0\.0\.1:443 at TCPConnectWrap x+$/);
    expect(encoder.encode(failed.error.message).byteLength).toBe(256);
  });

  it.each([
    [{ kind: "error", code: "MODEL_PROVIDER_FAILED", message: "", retryable: false }, "Pi model settlement error"],
    [{ kind: "interrupted_unknown", reason: "turn aborted\nwhile the model request was in flight" },
      "turn aborted while the model request was in flight"],
    [{ kind: "abandoned", reason: "échec" }, "échec"],
  ] as const)("accepts %j", async (outcome, message) => {
    const failed = await settleModel("session_settlement_text_kinds", outcome);
    expect(failed).toMatchObject({
      kind: "turn_error",
      error: { code: "PI_MODEL_SETTLEMENT_FAILED", message },
    });
  });

  it("hands a multi-line tool error to the core unchanged", async () => {
    const message = "exit status 1\nstderr: no such file or directory";
    const core = scriptedCore((context, call) => {
      if (call === 1) {
        return {
          kind: "tool_requests",
          state: { phase: "tools" },
          requests: [{ service: "external-tool", operation: "run", replayPolicy: "never", payload: {} }],
        };
      }
      if (context.input.kind !== "tool_settlements") throw new Error("expected tool settlements");
      expect(context.input.results[0]?.settlement).toEqual({
        kind: "error",
        code: "effect.failed",
        message,
        retryable: true,
      });
      return { kind: "turn_complete", state: { phase: "done" }, result: { ok: true } };
    });
    const engine = new LowLevelPiAgentEngine(identity("session_settlement_text_tool"), core.factory);
    const tool = await engine.step({ authority: authority(), checkpoint: await genesis(engine) });
    if (tool.kind !== "effect_request") throw new Error("expected tool request");
    const done = await engine.step({
      authority: authority(),
      checkpoint: tool.checkpoint,
      settlement: {
        requestDigest: tool.request.requestDigest,
        outcome: { kind: "error", code: "effect.failed", message, retryable: true },
      },
    });
    expect(done.kind).toBe("turn_complete");
  });

  it.each([
    ["longer than 4096 bytes", "x".repeat(4_097)],
    ["longer than 4096 bytes once encoded", "é".repeat(2_049)],
    ["an unpaired surrogate", "bad\ud800text"],
    ["not a string", 7],
  ])("still rejects a message that is %s", async (_name, message) => {
    await expect(settleModel("session_settlement_text_invalid", {
      kind: "error",
      code: "MODEL_PROVIDER_FAILED",
      message: message as string,
      retryable: false,
    })).resolves.toMatchObject({ kind: "turn_error", error: { code: "SETTLEMENT_INVALID" } });
  });

  it("still requires the error code to be a bounded identifier", async () => {
    await expect(settleModel("session_settlement_text_code", {
      kind: "error",
      code: "two\nlines",
      message: "boom",
      retryable: false,
    })).resolves.toMatchObject({ kind: "turn_error", error: { code: "SETTLEMENT_INVALID" } });
  });
});
