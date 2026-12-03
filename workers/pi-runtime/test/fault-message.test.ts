import { isCanonicalText, type NormalizedValue } from "@circulusd/protocol-types";
import { describe, expect, it } from "vitest";

import {
  LowLevelPiAgentEngine,
  createOpaqueTurnAuthority,
  createPiAgentCoreFactory,
  createPiAgentCoreInitialState,
} from "../src/index.ts";
import { boundedErrorText } from "../src/validation.ts";
import { genesis, identity, scriptedCore, successSettlement } from "./helpers.ts";

const MODEL = {
  id: "circulusd-test-model",
  api: "circulusd-model-gateway",
  provider: "circulusd",
  reasoning: false,
  input: ["text"],
  contextWindow: 8_192,
  maxTokens: 1_024,
} as const;
const encoder = new TextEncoder();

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

// Drives a real Pi turn up to the tool request for one "echo" call.
async function echoToolRequest(sessionId: string) {
  const engine = piEngine(sessionId);
  const model = await engine.step({
    authority: authority(),
    checkpoint: await engine.createGenesisCheckpoint({
      turnId: "turn_fault_message",
      input: { prompt: "hello", timestamp: 1_700_000_000_000 },
      initialCoreState: createPiAgentCoreInitialState(),
    }),
  });
  if (model.kind !== "effect_request") throw new Error("expected model request");
  const tool = await piEngine(sessionId).step({
    authority: authority(),
    checkpoint: model.checkpoint,
    settlement: successSettlement(model.request.requestDigest, {
      version: 1,
      message: {
        role: "assistant",
        content: [{ type: "toolCall", id: "call_a", name: "echo", arguments: { text: "a" } }],
        api: MODEL.api,
        provider: MODEL.provider,
        model: MODEL.id,
        usage: {
          input: 1, output: 1, cacheRead: 0, cacheWrite: 0, totalTokens: 2,
          cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
        },
        stopReason: "toolUse",
        timestamp: 1_700_000_000_001,
      },
    }),
  });
  if (tool.kind !== "effect_request") throw new Error("expected tool request");
  return tool;
}

describe("terminal fault messages", () => {
  it.each([
    ["a control character", "line1\nline2"],
    ["a long name", "k".repeat(200)],
  ])("ends the turn when tool details nest too deep under a key with %s", async (_name, key) => {
    const sessionId = "session_fault_message_details";
    const tool = await echoToolRequest(sessionId);
    // The settlement itself is within the depth limit. The model request that
    // would carry it is not, and the fault message quotes the whole key path.
    let details: NormalizedValue = "leaf";
    for (let depth = 0; depth < 59; depth += 1) details = { [key]: details };
    const settlement = successSettlement(tool.request.requestDigest, {
      version: 1,
      toolCallId: "call_a",
      toolName: "echo",
      content: [{ type: "text", text: "ok" }],
      details,
      isError: false,
      timestamp: 1_700_000_000_002,
    });

    const failed = await piEngine(sessionId).step({
      authority: authority(),
      checkpoint: tool.checkpoint,
      settlement,
    });

    if (failed.kind !== "turn_error") throw new Error("expected a terminal error");
    expect(failed.error.code).toBe("CORE_OUTPUT_INVALID");
    expect(failed.error.message).toMatch(/^core\.output is not a bounded protocol value: /);
    expect(failed.error.message).not.toMatch(/\p{Cc}/u);
    expect(encoder.encode(failed.error.message).byteLength).toBeLessThanOrEqual(1_024);
    expect(await piEngine(sessionId).step({
      authority: authority(),
      checkpoint: tool.checkpoint,
      settlement,
    })).toEqual(failed);
  });

  it.each([
    ["a control character", "bad\u0000key"],
    ["an unpaired surrogate", "bad\ud800key"],
    ["more than 30 combining marks", `a${"́".repeat(31)}`],
    ["5000 bytes", "k".repeat(5_000)],
  ])("ends the turn when an extension returns an unknown patch field with %s", async (_name, key) => {
    const core = scriptedCore(() => ({
      kind: "model_request",
      state: { phase: "model" },
      request: { service: "model", operation: "complete", replayPolicy: "never", payload: {} },
    }));
    const engine = new LowLevelPiAgentEngine(identity("session_fault_message_hook"), core.factory);
    engine.registerExtension({
      manifest: { id: "bad-patch", priority: 0, tools: [], patchableFields: {} },
      create: () => ({
        async beforeModelRequest() {
          return { [key]: 1 };
        },
      }),
    });

    const failed = await engine.step({ authority: authority(), checkpoint: await genesis(engine) });

    if (failed.kind !== "turn_error") throw new Error("expected a terminal error");
    expect(failed.error.code).toBe("EXTENSION_OUTPUT_INVALID");
    expect(failed.error.message).not.toMatch(/\p{Cc}/u);
    expect(isCanonicalText(failed.error.message)).toBe(true);
    expect(encoder.encode(failed.error.message).byteLength).toBeLessThanOrEqual(1_024);
  });
});

describe("boundedErrorText", () => {
  it.each([
    ["plain text", "boom", "boom"],
    ["control characters and line breaks", " a\r\n\tb\u0000c d ", "a b c d"],
    ["an unpaired surrogate", "a\ud800b", "a�b"],
    ["text that is not NFC", "é", "é"],
    ["empty text", "", "FALLBACK"],
    ["only white space", " \n\t ", "FALLBACK"],
    ["more than 30 combining marks", `a${"́".repeat(31)}`, "FALLBACK"],
    ["leading white space longer than the bound", `${"\n".repeat(100)}boom`, "boom"],
  ])("handles %s", (_name, input, expected) => {
    expect(boundedErrorText(input, "FALLBACK", 16)).toBe(expected);
  });

  it("truncates on a code point boundary and stays NFC", () => {
    const bounded = boundedErrorText(`${"a".repeat(14)}\u{1F600}\u{1F600}`, "FALLBACK", 16);
    expect(bounded).toBe("a".repeat(14));
    const combining = boundedErrorText(`${"a".repeat(13)}é́́`, "FALLBACK", 16);
    expect(isCanonicalText(combining)).toBe(true);
    expect(encoder.encode(combining).byteLength).toBeLessThanOrEqual(16);
  });
});
