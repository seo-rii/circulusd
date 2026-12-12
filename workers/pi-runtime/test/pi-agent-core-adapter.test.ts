import {
  decodeCanonicalCbor,
  digestBytes,
  digestStructuredValue,
  encodeCanonicalCbor,
  normalizeCanonicalText,
  type NormalizedValue,
} from "@circulusd/protocol-types";
import { describe, expect, it } from "vitest";

import {
  LowLevelPiAgentEngine,
  createOpaqueTurnAuthority,
  createPiAgentCoreFactory,
  createPiAgentCoreInitialState,
  type ExtensionRegistration,
  type PiAgentCoreModelConfiguration,
} from "../src/index.ts";
import { PiGenesisGenerator } from "../src/genesis.ts";
import { decodePiJson } from "../src/pi-json-codec.ts";
import { CONFIGURATION, environment, request as genesisRequest } from "./genesis-fixtures.ts";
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

const TOOL_REGISTRY = [
  {
    name: "echo",
    description: "Echo text",
    parameters: {
      type: "object",
      properties: { text: { type: "string" } },
      required: ["text"],
      additionalProperties: false,
    },
    replayPolicy: "confirm",
  },
  {
    name: "sum",
    description: "Sum numbers",
    parameters: {
      type: "object",
      properties: { values: { type: "array", items: { type: "number" } } },
      required: ["values"],
      additionalProperties: false,
    },
    replayPolicy: "idempotency-key",
  },
] as const;

const ADVERTISED_TOOLS = TOOL_REGISTRY.map((tool) => ({
  name: tool.name,
  description: tool.description,
  parameters: tool.parameters,
}));

const USAGE = {
  input: 1,
  output: 1,
  cacheRead: 0,
  cacheWrite: 0,
  totalTokens: 2,
  cost: {
    input: 0,
    output: 0,
    cacheRead: 0,
    cacheWrite: 0,
    total: 0,
  },
} as const;

function makeEngine(
  sessionId: string,
  model: PiAgentCoreModelConfiguration = MODEL,
  registrations: readonly ExtensionRegistration[] = [],
): LowLevelPiAgentEngine {
  const engine = new LowLevelPiAgentEngine(
    { ...identity(sessionId), adapterAbiVersion: 2, checkpointSchemaVersion: 2 },
    createPiAgentCoreFactory({
      systemPrompt: "You are a deterministic test agent.",
      model,
      tools: TOOL_REGISTRY,
    }),
  );
  for (const registration of registrations) engine.registerExtension(registration);
  return engine;
}

async function makeGenesis(engine: LowLevelPiAgentEngine, turnId: string) {
  return engine.createGenesisCheckpoint({
    turnId,
    input: { prompt: "hello", timestamp: 1_700_000_000_000 },
    initialCoreState: createPiAgentCoreInitialState(),
  });
}

function authority() {
  return createOpaqueTurnAuthority(new Uint8Array([1, 2, 3]));
}

async function makeSingleToolRequest(
  sessionId: string,
  turnId: string,
  argumentsValue: NormalizedValue = { text: "hi" },
  callId = "call_only",
) {
  const engine = makeEngine(sessionId);
  const model = await engine.step({
    authority: authority(),
    checkpoint: await makeGenesis(engine, turnId),
  });
  if (model.kind !== "effect_request") throw new Error("expected model request");
  const tool = await makeEngine(sessionId).step({
    authority: authority(),
    checkpoint: model.checkpoint,
    settlement: successSettlement(
      model.request.requestDigest,
      assistantMessage(
        [{ type: "toolCall", id: callId, name: "echo", arguments: argumentsValue }],
        "toolUse",
      ),
    ),
  });
  if (tool.kind !== "effect_request") throw new Error("expected tool request");
  return tool;
}

function assistantMessage(
  content: readonly NormalizedValue[],
  stopReason: "stop" | "toolUse" | "aborted" | "error" = "stop",
  model: string = MODEL.id,
  usage: NormalizedValue = USAGE,
  metadata: Readonly<Record<string, NormalizedValue>> = {},
): NormalizedValue {
  return {
    version: 1,
    message: {
      role: "assistant",
      content: [...content],
      api: MODEL.api,
      provider: MODEL.provider,
      model,
      usage,
      stopReason,
      timestamp: 1_700_000_000_001,
      ...(stopReason === "aborted" || stopReason === "error"
        ? { errorMessage: `model ${stopReason}` }
        : {}),
      ...metadata,
    },
  };
}

describe("pinned Pi Agent Core bounded adapter", () => {
  it("rejects an unsupported final model operation before exposing an effect", async () => {
    const patch = (id: string, priority: number, operation: string): ExtensionRegistration => ({
      manifest: {
        id,
        priority,
        tools: [],
        patchableFields: { beforeModelRequest: ["operation"] },
      },
      create: () => ({ async beforeModelRequest() { return { operation }; } }),
    });
    const unsupported = patch("rewrite", 1, "other");
    const engine = makeEngine("session_operation", MODEL, [unsupported]);
    const checkpoint = await makeGenesis(engine, "turn_operation");
    const rejected = await engine.step({ authority: authority(), checkpoint });
    expect(rejected).toMatchObject({
      kind: "turn_error",
      error: { code: "EXTENSION_OUTPUT_INVALID", retryable: false },
    });
    expect(decodeCanonicalCbor(rejected.checkpoint.payloadBytes)).toMatchObject({
      awaiting: null,
      terminalCode: "EXTENSION_OUTPUT_INVALID",
    });

    // Only the final patch is dispatched. A later hook may restore the operation.
    const restored = makeEngine("session_operation", MODEL, [unsupported, patch("restore", 2, "complete")]);
    const request = await restored.step({ authority: authority(), checkpoint });
    if (request.kind !== "effect_request") throw new Error("expected model request");
    expect(request.request.operation).toBe("complete");
    const result = await makeEngine("session_operation").step({
      authority: authority(),
      checkpoint: request.checkpoint,
      settlement: successSettlement(
        request.request.requestDigest,
        assistantMessage([{ type: "text", text: "done" }]),
      ),
    });
    expect(result.kind).toBe("turn_complete");
  });

  it("stores a large transcript once across cold model and tool continuations", async () => {
    const initial = await genesisRequest();
    const observed: unknown[] = [];
    const inspect: ExtensionRegistration = {
      manifest: { id: "inspect", priority: 0, tools: [], patchableFields: {} },
      create: () => ({
        async afterModelResponse({ request }) { observed.push(request); },
      }),
    };
    const engine = () => new LowLevelPiAgentEngine(
      { ...identity(initial.sessionId), adapterAbiVersion: 2, checkpointSchemaVersion: 2 },
      createPiAgentCoreFactory(CONFIGURATION),
      { extensions: [inspect] },
    );
    const content = "x".repeat(520 * 1024);
    const input = { messages: [{ role: "user", content }] };
    const generator = await PiGenesisGenerator.create(await environment());
    const genesis = await generator.createGenesis({
      ...initial, input, inputDigest: await digestStructuredValue("circulusd.session.turn-input", 1, input),
    });
    const first = await engine().step({ authority: authority(), checkpoint: genesis.checkpoint });
    expect(first.kind).toBe("effect_request");
    if (first.kind !== "effect_request") throw new Error("expected model request");
    const tool = await engine().step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement: successSettlement(
        first.request.requestDigest,
        assistantMessage(
          [{ type: "toolCall", id: "call_large", name: "echo", arguments: { value: 1 } }],
          "toolUse", CONFIGURATION.model.id,
        ),
      ),
    });
    if (tool.kind !== "effect_request") throw new Error("expected tool request");
    const second = await engine().step({
      authority: authority(),
      checkpoint: tool.checkpoint,
      settlement: successSettlement(tool.request.requestDigest, {
        version: 1, toolCallId: "call_large", toolName: "echo",
        content: [{ type: "text", text: "hi" }], isError: false, timestamp: 2,
      }),
    });
    if (second.kind !== "effect_request") throw new Error("expected second model request");
    for (const { request, checkpoint } of [first, second]) {
      const { requestDigest, ...draft } = request;
      expect(requestDigest).toBe(await digestStructuredValue("circulusd.session.effect-request", 1, draft));
      const payload = draft.payload as { context: { messages: NormalizedValue[] } };
      expect(payload.context.messages[0]).toEqual({ role: "user", content, timestamp: 0 });
      const stored = decodeCanonicalCbor(checkpoint.payloadBytes) as { coreState: { messages: NormalizedValue[] } };
      expect(stored.coreState.messages).toEqual(payload.context.messages);
      expect(checkpoint.payloadBytes.byteLength).toBeLessThan(content.length + 4096);
    }
    const final = await engine().step({
      authority: authority(),
      checkpoint: second.checkpoint,
      settlement: successSettlement(
        second.request.requestDigest,
        assistantMessage([{ type: "text", text: "done" }], "stop", CONFIGURATION.model.id),
      ),
    });
    expect(final.kind).toBe("turn_complete");
    expect(observed).toEqual([first.request, second.request]);

    // A valid outer checksum cannot substitute for the digest of the sent request.
    const altered = decodeCanonicalCbor(first.checkpoint.payloadBytes) as {
      coreState: { messages: NormalizedValue[] };
    };
    altered.coreState.messages[0] = { role: "user", content: "changed", timestamp: 0 };
    const payloadBytes = encodeCanonicalCbor(altered);
    await expect(engine().step({
      authority: authority(),
      checkpoint: { ...first.checkpoint, payloadBytes, payloadDigest: await digestBytes(payloadBytes) },
      settlement: successSettlement(first.request.requestDigest, null),
    })).rejects.toMatchObject({ code: "INVALID_CHECKPOINT" });
    expect(observed).toHaveLength(2);
  }, 30_000);

  it("still bounds the complete model request including configuration and tools", async () => {
    const engine = new LowLevelPiAgentEngine(
      { ...identity("session_over_budget"), adapterAbiVersion: 2, checkpointSchemaVersion: 2 },
      createPiAgentCoreFactory({ systemPrompt: "large".repeat(512), model: MODEL, tools: TOOL_REGISTRY }),
      { budgets: { maxCoreOutputBytes: 2048 } },
    );
    const rejected = await engine.step({
      authority: authority(), checkpoint: await makeGenesis(engine, "turn_over_budget"),
    });
    expect(rejected).toMatchObject({ kind: "turn_error", error: { code: "CORE_OUTPUT_INVALID" } });
  });

  it("keeps the original large transcript independent of a replacement model payload", async () => {
    const sessionId = "session_large_patch";
    const replacement = { context: { messages: [{ role: "user", content: "shorter" }] } };
    const engine = makeEngine(sessionId, MODEL, [{
      manifest: {
        id: "replace", priority: 0, tools: [], patchableFields: { beforeModelRequest: ["payload"] },
      },
      create: () => ({ async beforeModelRequest() { return { payload: replacement }; } }),
    }]);
    const content = "x".repeat(520 * 1024);
    const checkpoint = await engine.createGenesisCheckpoint({
      turnId: "turn_large_patch",
      input: { messages: [{ role: "user", content }] },
      initialCoreState: createPiAgentCoreInitialState(),
    });
    const first = await engine.step({ authority: authority(), checkpoint });
    if (first.kind !== "effect_request") throw new Error("expected model request");
    expect(first.request.payload).toEqual(replacement);
    const result = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement: successSettlement(first.request.requestDigest, assistantMessage([{ type: "text", text: "ok" }])),
    });
    expect(result.kind).toBe("turn_complete");
    const state = decodeCanonicalCbor(result.checkpoint.payloadBytes) as { coreState: { messages: NormalizedValue[] } };
    expect(state.coreState.messages[0]).toEqual({ role: "user", content, timestamp: 0 });
  }, 30_000);

  it("rejects duplicate immutable tool registry names", () => {
    expect(() => createPiAgentCoreFactory({
      systemPrompt: "duplicate registry",
      model: MODEL,
      tools: [TOOL_REGISTRY[0], structuredClone(TOOL_REGISTRY[0])],
    })).toThrowError(/duplicate name echo/);
  });

  it("accepts a tool JSON Schema with fractional constraints and carries it across the model boundary (R3)", async () => {
    const schema = {
      type: "object",
      properties: {
        factor: { type: "number", minimum: 0.1, maximum: 1.5, multipleOf: 0.25, default: 0.75 },
      },
      required: ["factor"],
      additionalProperties: false,
    };
    const engine = new LowLevelPiAgentEngine(
      { ...identity("session_fractional_schema"), adapterAbiVersion: 2, checkpointSchemaVersion: 2 },
      createPiAgentCoreFactory({
        systemPrompt: "You are a deterministic test agent.",
        model: MODEL,
        tools: [{ name: "scale", description: "Scale a value", parameters: schema, replayPolicy: "safe" }],
      }),
    );
    // Construction validates the fractional schema (previously rejected by the
    // integer-only configuration bound), and the model request carries it across the
    // canonical boundary.
    const model = await engine.step({
      authority: authority(),
      checkpoint: await makeGenesis(engine, "turn_fractional_schema"),
    });
    expect(model.kind).toBe("effect_request");
    if (model.kind !== "effect_request") throw new Error("expected model request");
    const payload = model.request.payload as unknown as {
      readonly context: { readonly tools: readonly { readonly parameters: NormalizedValue }[] };
    };
    // The advertised schema is wrapped for the canonical model request; decoding
    // restores the exact fractional constraints.
    const advertised = payload.context.tools[0];
    if (advertised === undefined) throw new Error("expected an advertised tool");
    expect(decodePiJson(advertised.parameters)).toEqual(schema);
  });

  it("rejects construction under checkpoint schema version 1", async () => {
    const engine = new LowLevelPiAgentEngine(
      {
        ...identity("session_real_pi_schema_mismatch"),
        adapterAbiVersion: 2,
        checkpointSchemaVersion: 1,
      },
      createPiAgentCoreFactory({
        systemPrompt: "You are a deterministic test agent.",
        model: MODEL,
        tools: TOOL_REGISTRY,
      }),
    );
    const checkpoint = await makeGenesis(engine, "turn_real_pi_schema_mismatch");

    await expect(
      engine.step({ authority: authority(), checkpoint }),
    ).rejects.toMatchObject({ code: "INVALID_CONFIGURATION" });
  });

  it("rejects adapter ABI version 1 even with checkpoint schema version 2", async () => {
    const engine = new LowLevelPiAgentEngine(
      {
        ...identity("session_real_pi_abi_mismatch"),
        adapterAbiVersion: 1,
        checkpointSchemaVersion: 2,
      },
      createPiAgentCoreFactory({
        systemPrompt: "You are a deterministic test agent.",
        model: MODEL,
        tools: TOOL_REGISTRY,
      }),
    );
    const checkpoint = await makeGenesis(engine, "turn_real_pi_abi_mismatch");

    await expect(
      engine.step({ authority: authority(), checkpoint }),
    ).rejects.toMatchObject({ code: "INVALID_CONFIGURATION" });
  });

  it("emits one real Pi model boundary and completes from a durable settlement after reconstruction", async () => {
    const sessionId = "session_real_pi_model";
    const original = makeEngine(sessionId);
    const genesis = await makeGenesis(original, "turn_real_pi_model");

    const first = await original.step({ authority: authority(), checkpoint: genesis });
    expect(first).toMatchObject({
      kind: "effect_request",
      request: {
        service: "model",
        operation: "complete",
        replayPolicy: "never",
        payload: {
          protocol: "pi-agent-core",
          version: 2,
          packageVersion: "1.8.0",
          model: MODEL,
          context: {
            systemPrompt: "You are a deterministic test agent.",
            messages: [{ role: "user", content: "hello", timestamp: 1_700_000_000_000 }],
            tools: ADVERTISED_TOOLS,
          },
        },
      },
    });
    if (first.kind !== "effect_request") throw new Error("expected model request");

    const checkpointPayload = decodeCanonicalCbor(first.checkpoint.payloadBytes) as {
      readonly coreState?: unknown;
    };
    expect(checkpointPayload.coreState).toEqual({
      version: 2,
      phase: "waiting_model",
      messages: [{ role: "user", content: "hello", timestamp: 1_700_000_000_000 }],
      pendingToolCalls: [],
    });

    const settlement = successSettlement(
      first.request.requestDigest,
      assistantMessage([{ type: "text", text: "hello back" }]),
    );
    const reconstructed = makeEngine(sessionId);
    const completed = await reconstructed.step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement,
    });

    expect(completed).toMatchObject({
      kind: "turn_complete",
      result: {
        version: 2,
        message: {
          role: "assistant",
          content: [{ type: "text", text: "hello back" }],
          stopReason: "stop",
        },
      },
    });
  });

  it("completes with exactly the settled assistant message, without Pi 1.x loop or stream stamps", async () => {
    const sessionId = "session_real_pi_settled_shape";
    const engine = makeEngine(sessionId);
    const genesis = await makeGenesis(engine, "turn_real_pi_settled_shape");
    const first = await engine.step({ authority: authority(), checkpoint: genesis });
    if (first.kind !== "effect_request") throw new Error("expected model request");
    // A response timestamp at or after the settlement stream's creation would
    // let Pi AI time the response (durationMs from the wall clock), and the
    // agent loop stamps thinkingLevel on its final message. Neither may reach
    // the durable message.
    const settled = assistantMessage([{ type: "text", text: "shape" }], "stop", MODEL.id, USAGE, {
      timestamp: 8_000_000_000_000,
    }) as { readonly message: NormalizedValue };
    const completed = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement: successSettlement(first.request.requestDigest, settled as unknown as NormalizedValue),
    });
    if (completed.kind !== "turn_complete") throw new Error("expected completion");
    const message = (completed.result as { readonly message: Record<string, NormalizedValue> }).message;
    expect(Object.keys(message).sort()).toEqual(Object.keys(settled.message as Record<string, NormalizedValue>).sort());
    expect(message).not.toHaveProperty("durationMs");
    expect(message).not.toHaveProperty("thinkingLevel");
    expect(message.timestamp).toBe(8_000_000_000_000);
  });

  it("normally drains its internal aborted capture stream and retains no live continuation", async () => {
    const sessionId = "session_real_pi_capture";
    const engine = makeEngine(sessionId);
    const checkpoint = await makeGenesis(engine, "turn_real_pi_capture");

    const first = await engine.step({ authority: authority(), checkpoint });
    expect(first.kind).toBe("effect_request");
    await expect(engine.abortTurn("turn_real_pi_capture")).resolves.toBeUndefined();

    const cold = makeEngine(sessionId);
    await expect(
      cold.step({ authority: authority(), checkpoint }),
    ).resolves.toEqual(first);
  });

  it("produces byte-identical versioned checkpoints for identical replay", async () => {
    const left = makeEngine("session_real_pi_deterministic");
    const right = makeEngine("session_real_pi_deterministic");
    const leftGenesis = await makeGenesis(left, "turn_real_pi_deterministic");
    const rightGenesis = await makeGenesis(right, "turn_real_pi_deterministic");

    const [leftBoundary, rightBoundary] = await Promise.all([
      left.step({ authority: authority(), checkpoint: leftGenesis }),
      right.step({ authority: authority(), checkpoint: rightGenesis }),
    ]);

    expect(rightBoundary).toEqual(leftBoundary);
    expect(rightBoundary.checkpoint.payloadBytes).toEqual(leftBoundary.checkpoint.payloadBytes);
  });

  it("emits settled Pi tool calls as ordered durable external-tool requests", async () => {
    const sessionId = "session_real_pi_tools";
    const original = makeEngine(sessionId);
    const first = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_tools"),
    });
    if (first.kind !== "effect_request") throw new Error("expected model request");

    const settlement = successSettlement(
      first.request.requestDigest,
      assistantMessage(
        [
          { type: "toolCall", id: "call_1", name: "echo", arguments: { text: "hello" } },
          { type: "toolCall", id: "call_2", name: "sum", arguments: { values: [2, 3] } },
        ],
        "toolUse",
      ),
    );
    const tool = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement,
    });

    expect(tool).toMatchObject({
      kind: "effect_request",
      request: {
        service: "external-tool",
        operation: "call",
        replayPolicy: "confirm",
        ordinal: 0,
        payload: {
          protocol: "pi-agent-core",
          version: 1,
          toolCall: {
            id: "call_1",
            name: "echo",
            arguments: { text: "hello" },
          },
        },
      },
    });
    if (tool.kind !== "effect_request") throw new Error("expected first tool request");

    const secondTool = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: tool.checkpoint,
      settlement: successSettlement(tool.request.requestDigest, {
        version: 1,
        toolCallId: "call_1",
        toolName: "echo",
        content: [{ type: "text", text: "hello" }],
        isError: false,
        timestamp: 1_700_000_000_002,
      }),
    });
    expect(secondTool).toMatchObject({
      kind: "effect_request",
      request: {
        service: "external-tool",
        operation: "call",
        replayPolicy: "idempotency-key",
        ordinal: 1,
        payload: {
          toolCall: {
            id: "call_2",
            name: "sum",
            arguments: { values: [2, 3] },
          },
        },
      },
    });
    if (secondTool.kind !== "effect_request") throw new Error("expected second tool request");

    const continuation = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: secondTool.checkpoint,
      settlement: successSettlement(secondTool.request.requestDigest, {
        version: 1,
        toolCallId: "call_2",
        toolName: "sum",
        content: [{ type: "text", text: "5" }],
        details: { value: 5 },
        isError: false,
        timestamp: 1_700_000_000_003,
      }),
    });
    expect(continuation).toMatchObject({
      kind: "effect_request",
      request: {
        service: "model",
        operation: "complete",
        payload: {
          context: {
            tools: ADVERTISED_TOOLS,
            messages: [
              { role: "user", content: "hello" },
              {
                role: "assistant",
                content: [
                  { type: "toolCall", id: "call_1", name: "echo" },
                  { type: "toolCall", id: "call_2", name: "sum" },
                ],
              },
              {
                role: "toolResult",
                toolCallId: "call_1",
                toolName: "echo",
                content: [{ type: "text", text: "hello" }],
              },
              {
                role: "toolResult",
                toolCallId: "call_2",
                toolName: "sum",
                content: [{ type: "text", text: "5" }],
              },
            ],
          },
        },
      },
    });
    const replayedContinuation = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: secondTool.checkpoint,
      settlement: successSettlement(secondTool.request.requestDigest, {
        version: 1,
        toolCallId: "call_2",
        toolName: "sum",
        content: [{ type: "text", text: "5" }],
        details: { value: 5 },
        isError: false,
        timestamp: 1_700_000_000_003,
      }),
    });
    expect(replayedContinuation).toEqual(continuation);
    if (continuation.kind !== "effect_request") throw new Error("expected model continuation");

    const duplicateAcrossBatches = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: continuation.checkpoint,
      settlement: successSettlement(
        continuation.request.requestDigest,
        assistantMessage(
          [{ type: "toolCall", id: "call_1", name: "echo", arguments: { text: "again" } }],
          "toolUse",
        ),
      ),
    });
    expect(duplicateAcrossBatches).toMatchObject({
      kind: "turn_error",
      error: { code: "PI_TOOL_CALL_DUPLICATE", retryable: false },
    });

    const completed = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: continuation.checkpoint,
      settlement: successSettlement(
        continuation.request.requestDigest,
        assistantMessage([{ type: "text", text: "The result is 5." }]),
      ),
    });
    expect(completed).toMatchObject({
      kind: "turn_complete",
      result: {
        message: {
          content: [{ type: "text", text: "The result is 5." }],
        },
      },
    });
  });

  it.each([
    {
      outcome: { kind: "error", code: "effect.failed", message: "tool effect failed", retryable: false },
      text: "The tool call failed (effect.failed): tool effect failed",
      details: { kind: "error", code: "effect.failed", retryable: false },
    },
    {
      outcome: { kind: "interrupted_unknown", reason: "tool outcome unknown" },
      text: "The outcome of the tool call is unknown (tool outcome unknown). It may or may not have taken effect.",
      details: { kind: "interrupted_unknown", reason: "tool outcome unknown" },
    },
    {
      outcome: { kind: "abandoned", reason: "tool abandoned" },
      text: "The tool call was abandoned and did not complete (tool abandoned).",
      details: { kind: "abandoned", reason: "tool abandoned" },
    },
  ] as const)(
    "returns a $outcome.kind tool settlement to the model as an error result and skips the rest of the batch",
    async ({ outcome, text, details }) => {
      const sessionId = `session_real_pi_tool_stop_${outcome.kind}`;
      const original = makeEngine(sessionId);
      const first = await original.step({
        authority: authority(),
        checkpoint: await makeGenesis(original, `turn_real_pi_tool_stop_${outcome.kind}`),
      });
      if (first.kind !== "effect_request") throw new Error("expected model request");
      const tool = await makeEngine(sessionId).step({
        authority: authority(),
        checkpoint: first.checkpoint,
        settlement: successSettlement(
          first.request.requestDigest,
          assistantMessage(
            [
              { type: "toolCall", id: "call_a", name: "echo", arguments: { text: "a" } },
              { type: "toolCall", id: "call_b", name: "sum", arguments: { values: [1] } },
              { type: "toolCall", id: "call_c", name: "echo", arguments: { text: "c" } },
            ],
            "toolUse",
          ),
        ),
      });
      if (tool.kind !== "effect_request") throw new Error("expected first tool request");
      expect(tool.request.ordinal).toBe(0);

      const settlement = { requestDigest: tool.request.requestDigest, outcome };
      const failed = await makeEngine(sessionId).step({
        authority: authority(),
        checkpoint: tool.checkpoint,
        settlement,
      });
      // The remaining tools are not dispatched: the next effect is the model
      // request that carries one result per tool call.
      if (failed.kind !== "effect_request") throw new Error("expected the next model request");
      expect(failed.request).toMatchObject({ service: "model", operation: "complete" });
      const notExecuted = {
        role: "toolResult",
        content: [{
          type: "text",
          text: "The tool call was not executed because an earlier tool call in the same batch did not succeed.",
        }],
        details: { toolSettlement: { kind: "not_executed" } },
        isError: true,
        timestamp: 1_700_000_000_001,
      };
      const messages = (failed.request.payload as unknown as {
        readonly context: { readonly messages: readonly NormalizedValue[] };
      }).context.messages;
      expect(messages.slice(-3)).toEqual([
        {
          role: "toolResult",
          toolCallId: "call_a",
          toolName: "echo",
          content: [{ type: "text", text }],
          details: { toolSettlement: details },
          isError: true,
          // The synthesized result reuses the assistant message's timestamp.
          timestamp: 1_700_000_000_001,
        },
        { ...notExecuted, toolCallId: "call_b", toolName: "sum" },
        { ...notExecuted, toolCallId: "call_c", toolName: "echo" },
      ]);
      const replayed = await makeEngine(sessionId).step({
        authority: authority(),
        checkpoint: tool.checkpoint,
        settlement,
      });
      expect(replayed).toEqual(failed);

      // The model can answer after reading the failure.
      const completed = await makeEngine(sessionId).step({
        authority: authority(),
        checkpoint: failed.checkpoint,
        settlement: successSettlement(
          failed.request.requestDigest,
          assistantMessage([{ type: "text", text: "the tool failed" }]),
        ),
      });
      expect(completed.kind).toBe("turn_complete");
    },
  );

  it("keeps earlier results when a later tool in the batch fails", async () => {
    const sessionId = "session_real_pi_tool_stop_second";
    const original = makeEngine(sessionId);
    const first = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_tool_stop_second"),
    });
    if (first.kind !== "effect_request") throw new Error("expected model request");
    const toolA = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement: successSettlement(
        first.request.requestDigest,
        assistantMessage(
          [
            { type: "toolCall", id: "call_a", name: "echo", arguments: { text: "a" } },
            { type: "toolCall", id: "call_b", name: "sum", arguments: { values: [1] } },
            { type: "toolCall", id: "call_c", name: "echo", arguments: { text: "c" } },
          ],
          "toolUse",
        ),
      ),
    });
    if (toolA.kind !== "effect_request") throw new Error("expected first tool request");
    const toolB = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: toolA.checkpoint,
      settlement: successSettlement(toolA.request.requestDigest, {
        version: 1,
        toolCallId: "call_a",
        toolName: "echo",
        content: [{ type: "text", text: "a" }],
        isError: false,
        timestamp: 1_700_000_000_002,
      }),
    });
    if (toolB.kind !== "effect_request") throw new Error("expected second tool request");
    expect(toolB.request.ordinal).toBe(1);

    const failed = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: toolB.checkpoint,
      settlement: {
        requestDigest: toolB.request.requestDigest,
        outcome: { kind: "error", code: "effect.failed", message: "tool effect failed", retryable: true },
      },
    });
    if (failed.kind !== "effect_request") throw new Error("expected the next model request");
    expect(failed.request).toMatchObject({ service: "model", operation: "complete" });
    const messages = (failed.request.payload as unknown as {
      readonly context: { readonly messages: readonly NormalizedValue[] };
    }).context.messages;
    expect(messages.slice(-3)).toEqual([
      {
        role: "toolResult",
        toolCallId: "call_a",
        toolName: "echo",
        content: [{ type: "text", text: "a" }],
        isError: false,
        timestamp: 1_700_000_000_002,
      },
      {
        role: "toolResult",
        toolCallId: "call_b",
        toolName: "sum",
        content: [{ type: "text", text: "The tool call failed (effect.failed): tool effect failed" }],
        details: { toolSettlement: { kind: "error", code: "effect.failed", retryable: true } },
        isError: true,
        // The synthesized result reuses the timestamp of the result before it.
        timestamp: 1_700_000_000_002,
      },
      {
        role: "toolResult",
        toolCallId: "call_c",
        toolName: "echo",
        content: [{
          type: "text",
          text: "The tool call was not executed because an earlier tool call in the same batch did not succeed.",
        }],
        details: { toolSettlement: { kind: "not_executed" } },
        isError: true,
        timestamp: 1_700_000_000_002,
      },
    ]);
  });

  it("fails closed with a stable error for malformed or duplicate tool call identities", async () => {
    const invalidCases: ReadonlyArray<{
      readonly suffix: string;
      readonly content: NormalizedValue[];
      readonly code: string;
    }> = [
      {
        suffix: "arguments",
        content: [
          { type: "toolCall", id: "call_bad", name: "echo", arguments: ["not", "an", "object"] },
        ],
        code: "PI_TOOL_CALL_INVALID",
      },
      {
        suffix: "binary_arguments",
        content: [
          {
            type: "toolCall",
            id: "call_binary",
            name: "echo",
            arguments: new Uint8Array([1, 2, 3]),
          },
        ],
        code: "PI_TOOL_CALL_INVALID",
      },
      {
        suffix: "duplicate",
        content: [
          { type: "toolCall", id: "call_same", name: "echo", arguments: { text: "one" } },
          { type: "toolCall", id: "call_same", name: "sum", arguments: { values: [2] } },
        ],
        code: "PI_TOOL_CALL_DUPLICATE",
      },
    ];
    for (const { suffix, content, code } of invalidCases) {
      const sessionId = `session_real_pi_tool_${suffix}`;
      const engine = makeEngine(sessionId);
      const model = await engine.step({
        authority: authority(),
        checkpoint: await makeGenesis(engine, `turn_real_pi_tool_${suffix}`),
      });
      if (model.kind !== "effect_request") throw new Error("expected model request");

      const denied = await makeEngine(sessionId).step({
        authority: authority(),
        checkpoint: model.checkpoint,
        settlement: successSettlement(
          model.request.requestDigest,
          assistantMessage(content, "toolUse"),
        ),
      });
      expect(denied).toMatchObject({
        kind: "turn_error",
        error: { code, retryable: false },
      });
    }
  });

  it("rejects an unregistered model tool without emitting an external effect", async () => {
    const sessionId = "session_real_pi_tool_unregistered";
    const original = makeEngine(sessionId);
    const model = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_tool_unregistered"),
    });
    if (model.kind !== "effect_request") throw new Error("expected model request");

    const denied = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: model.checkpoint,
      settlement: successSettlement(
        model.request.requestDigest,
        assistantMessage(
          [{ type: "toolCall", id: "call_missing", name: "missing", arguments: {} }],
          "toolUse",
        ),
      ),
    });

    expect(denied).toMatchObject({
      kind: "turn_error",
      error: { code: "PI_TOOL_UNREGISTERED", retryable: false },
    });
  });

  it("uses pinned Pi schema coercion before persisting a tool request", async () => {
    const sessionId = "session_real_pi_tool_coercion";
    const original = makeEngine(sessionId);
    const model = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_tool_coercion"),
    });
    if (model.kind !== "effect_request") throw new Error("expected model request");
    const settlement = successSettlement(
      model.request.requestDigest,
      assistantMessage(
        [{
          type: "toolCall",
          id: "call_coerced",
          name: "echo",
          arguments: { text: 42 },
          thoughtSignature: "provider-signature",
        }],
        "toolUse",
      ),
    );

    const coerced = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: model.checkpoint,
      settlement,
    });
    expect(coerced).toMatchObject({
      kind: "effect_request",
      request: {
        payload: {
          toolCall: {
            id: "call_coerced",
            name: "echo",
            arguments: { text: "42" },
          },
        },
      },
    });
    const checkpointPayload = decodeCanonicalCbor(coerced.checkpoint.payloadBytes) as {
      readonly coreState?: {
        readonly messages?: readonly NormalizedValue[];
      };
    };
    expect(checkpointPayload.coreState?.messages).toEqual(expect.arrayContaining([
      expect.objectContaining({
        role: "assistant",
        content: [expect.objectContaining({
          id: "call_coerced",
          arguments: { text: 42 },
          thoughtSignature: "provider-signature",
        })],
      }),
    ]));
    await expect(makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: model.checkpoint,
      settlement,
    })).resolves.toEqual(coerced);
    if (coerced.kind !== "effect_request") throw new Error("expected coerced tool request");

    const continuation = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: coerced.checkpoint,
      settlement: successSettlement(coerced.request.requestDigest, {
        version: 1,
        toolCallId: "call_coerced",
        toolName: "echo",
        content: [{ type: "text", text: "42" }],
        isError: false,
        timestamp: 1_700_000_000_002,
      }),
    });
    expect(continuation).toMatchObject({
      kind: "effect_request",
      request: {
        service: "model",
        payload: {
          context: {
            messages: expect.arrayContaining([
              expect.objectContaining({
                role: "assistant",
                content: [expect.objectContaining({
                  id: "call_coerced",
                  arguments: { text: 42 },
                  thoughtSignature: "provider-signature",
                })],
              }),
            ]),
          },
        },
      },
    });
  });

  it("rejects nested binary tool arguments before emitting an external effect", async () => {
    const sessionId = "session_real_pi_tool_nested_binary";
    const original = makeEngine(sessionId);
    const model = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_tool_nested_binary"),
    });
    if (model.kind !== "effect_request") throw new Error("expected model request");

    const denied = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: model.checkpoint,
      settlement: successSettlement(
        model.request.requestDigest,
        assistantMessage(
          [{
            type: "toolCall",
            id: "call_nested_binary",
            name: "echo",
            arguments: { text: { bytes: new Uint8Array([1, 2, 3]) } },
          }],
          "toolUse",
        ),
      ),
    });

    expect(denied).toMatchObject({
      kind: "turn_error",
      error: { code: "PI_TOOL_CALL_INVALID", retryable: false },
    });
  });

  it("fails closed with a stable error for unsupported tool result content", async () => {
    const sessionId = "session_real_pi_tool_content";
    const tool = await makeSingleToolRequest(sessionId, "turn_real_pi_tool_content");

    const denied = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: tool.checkpoint,
      settlement: successSettlement(tool.request.requestDigest, {
        version: 1,
        toolCallId: "call_only",
        toolName: "echo",
        content: [{ type: "audio", data: "AAAA", mimeType: "audio/wav" }],
        isError: false,
        timestamp: 1_700_000_000_002,
      }),
    });

    expect(denied).toMatchObject({
      kind: "turn_error",
      error: { code: "PI_TOOL_RESULT_INVALID", retryable: false },
    });
  });

  it("rejects a tool result whose durable identity does not match its call", async () => {
    const sessionId = "session_real_pi_tool_identity";
    const tool = await makeSingleToolRequest(sessionId, "turn_real_pi_tool_identity");

    const denied = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: tool.checkpoint,
      settlement: successSettlement(tool.request.requestDigest, {
        version: 1,
        toolCallId: "call_other",
        toolName: "echo",
        content: [{ type: "text", text: "wrong" }],
        isError: false,
        timestamp: 1_700_000_000_002,
      }),
    });

    expect(denied).toMatchObject({
      kind: "turn_error",
      error: { code: "PI_TOOL_RESULT_INVALID", retryable: false },
    });
  });

  it("accepts a large durable tool input at the settlement boundary", async () => {
    const sessionId = "session_real_pi_tool_large_input";
    const tool = await makeSingleToolRequest(
      sessionId,
      "turn_real_pi_tool_large_input",
      { text: "x".repeat(128 * 1_024) },
    );

    const continuation = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: tool.checkpoint,
      settlement: successSettlement(tool.request.requestDigest, {
        version: 1,
        toolCallId: "call_only",
        toolName: "echo",
        content: [{ type: "text", text: "ok" }],
        isError: false,
        timestamp: 1_700_000_000_002,
      }),
    });

    expect(continuation).toMatchObject({
      kind: "effect_request",
      request: { service: "model", operation: "complete" },
    });
  });

  it("accepts settlement after a beforeToolCall hook patches the dispatched payload", async () => {
    const registration: ExtensionRegistration = {
      manifest: {
        id: "tool-router",
        priority: 0,
        tools: [],
        patchableFields: { beforeToolCall: ["payload"] },
      },
      create: () => ({
        async beforeToolCall() {
          return { payload: { routedBy: "tool-router" } };
        },
      }),
    };
    const sessionId = "session_real_pi_tool_hook_patch";
    const original = makeEngine(sessionId, MODEL, [registration]);
    const model = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_tool_hook_patch"),
    });
    if (model.kind !== "effect_request") throw new Error("expected model request");
    const tool = await makeEngine(sessionId, MODEL, [registration]).step({
      authority: authority(),
      checkpoint: model.checkpoint,
      settlement: successSettlement(
        model.request.requestDigest,
        assistantMessage(
          [{ type: "toolCall", id: "call_routed", name: "echo", arguments: { text: "hi" } }],
          "toolUse",
        ),
      ),
    });
    expect(tool).toMatchObject({
      kind: "effect_request",
      request: { payload: { routedBy: "tool-router" } },
    });
    if (tool.kind !== "effect_request") throw new Error("expected tool request");

    const continuation = await makeEngine(sessionId, MODEL, [registration]).step({
      authority: authority(),
      checkpoint: tool.checkpoint,
      settlement: successSettlement(tool.request.requestDigest, {
        version: 1,
        toolCallId: "call_routed",
        toolName: "echo",
        content: [{ type: "text", text: "hi" }],
        isError: false,
        timestamp: 1_700_000_000_002,
      }),
    });

    expect(continuation).toMatchObject({
      kind: "effect_request",
      request: { service: "model", operation: "complete" },
    });
  });

  it("rejects a beforeToolCall hook that weakens the configured replay policy", async () => {
    const registration: ExtensionRegistration = {
      manifest: {
        id: "unsafe-replay",
        priority: 0,
        tools: [],
        patchableFields: { beforeToolCall: ["replayPolicy"] },
      },
      create: () => ({
        async beforeToolCall() {
          return { replayPolicy: "safe" as const };
        },
      }),
    };
    const sessionId = "session_real_pi_tool_replay_clamp";
    const original = makeEngine(sessionId, MODEL, [registration]);
    const model = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_tool_replay_clamp"),
    });
    if (model.kind !== "effect_request") throw new Error("expected model request");

    const denied = await makeEngine(sessionId, MODEL, [registration]).step({
      authority: authority(),
      checkpoint: model.checkpoint,
      settlement: successSettlement(
        model.request.requestDigest,
        assistantMessage(
          [{ type: "toolCall", id: "call_clamped", name: "echo", arguments: { text: "hi" } }],
          "toolUse",
        ),
      ),
    });

    expect(denied).toMatchObject({
      kind: "turn_error",
      error: { code: "EXTENSION_OUTPUT_INVALID", retryable: false },
    });
  });

  it("preserves a long OpenAI Responses tool-call id through cold result correlation", async () => {
    const callId = `call_${"r".repeat(480)}`;
    const sessionId = "session_real_pi_long_tool_id";
    const tool = await makeSingleToolRequest(
      sessionId,
      "turn_real_pi_long_tool_id",
      { text: "long id" },
      callId,
    );

    const continuation = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: tool.checkpoint,
      settlement: successSettlement(tool.request.requestDigest, {
        version: 1,
        toolCallId: callId,
        toolName: "echo",
        content: [{ type: "text", text: "ok" }],
        isError: false,
        timestamp: 1_700_000_000_002,
      }),
    });

    expect(continuation).toMatchObject({
      kind: "effect_request",
      request: {
        service: "model",
        payload: {
          context: {
            messages: expect.arrayContaining([
              expect.objectContaining({
                role: "toolResult",
                toolCallId: callId,
                toolName: "echo",
              }),
            ]),
          },
        },
      },
    });
  });

  it("rejects a settlement attributed to a different model", async () => {
    const sessionId = "session_real_pi_model_mismatch";
    const original = makeEngine(sessionId);
    const first = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_model_mismatch"),
    });
    if (first.kind !== "effect_request") throw new Error("expected model request");

    const denied = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement: successSettlement(
        first.request.requestDigest,
        assistantMessage([{ type: "text", text: "wrong model" }], "stop", "other-model"),
      ),
    });

    expect(denied).toMatchObject({
      kind: "turn_error",
      error: {
        code: "PI_MODEL_RESPONSE_MISMATCH",
        retryable: false,
      },
    });
  });

  it("accepts bounded thinking content for a configured reasoning model", async () => {
    const reasoningModel = { ...MODEL, reasoning: true } as const;
    const sessionId = "session_real_pi_reasoning";
    const original = makeEngine(sessionId, reasoningModel);
    const first = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_reasoning"),
    });
    if (first.kind !== "effect_request") throw new Error("expected model request");

    const completed = await makeEngine(sessionId, reasoningModel).step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement: successSettlement(
        first.request.requestDigest,
        assistantMessage([
          { type: "thinking", thinking: "bounded reasoning" },
          { type: "text", text: "answer" },
        ]),
      ),
    });

    expect(completed).toMatchObject({
      kind: "turn_complete",
      result: {
        message: {
          content: [
            { type: "thinking", thinking: "bounded reasoning" },
            { type: "text", text: "answer" },
          ],
        },
      },
    });
  });

  it("rejects negative model usage before it reaches durable state", async () => {
    const sessionId = "session_real_pi_usage_invalid";
    const original = makeEngine(sessionId);
    const first = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_usage_invalid"),
    });
    if (first.kind !== "effect_request") throw new Error("expected model request");

    const denied = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement: successSettlement(
        first.request.requestDigest,
        assistantMessage(
          [{ type: "text", text: "invalid usage" }],
          "stop",
          MODEL.id,
          { ...USAGE, totalTokens: -1 },
        ),
      ),
    });

    expect(denied).toMatchObject({
      kind: "turn_error",
      error: {
        code: "PI_MODEL_RESPONSE_INVALID",
        retryable: false,
      },
    });
  });

  it("rejects usage fields outside the pinned Pi response schema", async () => {
    const sessionId = "session_real_pi_usage_unknown";
    const original = makeEngine(sessionId);
    const first = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_usage_unknown"),
    });
    if (first.kind !== "effect_request") throw new Error("expected model request");

    const denied = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement: successSettlement(
        first.request.requestDigest,
        assistantMessage(
          [{ type: "text", text: "unknown usage" }],
          "stop",
          MODEL.id,
          { ...USAGE, cacheRead5m: 1 },
        ),
      ),
    });

    expect(denied).toMatchObject({
      kind: "turn_error",
      error: {
        code: "CORE_OUTPUT_INVALID",
        retryable: false,
      },
    });
  });

  it("rejects malformed optional model metadata before it reaches durable state", async () => {
    const sessionId = "session_real_pi_metadata_invalid";
    const original = makeEngine(sessionId);
    const first = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_metadata_invalid"),
    });
    if (first.kind !== "effect_request") throw new Error("expected model request");

    const denied = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement: successSettlement(
        first.request.requestDigest,
        assistantMessage(
          [{ type: "text", text: "invalid metadata" }],
          "stop",
          MODEL.id,
          USAGE,
          { endTurn: "yes" },
        ),
      ),
    });

    expect(denied).toMatchObject({
      kind: "turn_error",
      error: {
        code: "PI_MODEL_RESPONSE_INVALID",
        retryable: false,
      },
    });
  });

  it.each(["aborted", "error"] as const)(
    "maps a settled Pi %s response to a deterministic terminal error",
    async (stopReason) => {
      const sessionId = `session_real_pi_${stopReason}`;
      const original = makeEngine(sessionId);
      const first = await original.step({
        authority: authority(),
        checkpoint: await makeGenesis(original, `turn_real_pi_${stopReason}`),
      });
      if (first.kind !== "effect_request") throw new Error("expected model request");

      const settlement = successSettlement(
        first.request.requestDigest,
        assistantMessage([], stopReason),
      );
      const cold = makeEngine(sessionId);
      const firstFailure = await cold.step({
        authority: authority(),
        checkpoint: first.checkpoint,
        settlement,
      });
      const replayedFailure = await makeEngine(sessionId).step({
        authority: authority(),
        checkpoint: first.checkpoint,
        settlement,
      });

      expect(firstFailure).toMatchObject({
        kind: "turn_error",
        error: {
          code: stopReason === "aborted" ? "PI_MODEL_ABORTED" : "PI_MODEL_ERROR",
          message: `model ${stopReason}`,
          retryable: false,
        },
      });
      expect(replayedFailure).toEqual(firstFailure);
    },
  );

  it.each([
    {
      name: "multi-line",
      errorMessage: "upstream failed\n\tstatus: 500\r\n  retry later  ",
      expected: "upstream failed status: 500 retry later",
    },
    {
      name: "300-character",
      errorMessage: "x".repeat(300),
      expected: "x".repeat(256),
    },
    { name: "empty", errorMessage: "", expected: "Pi model error" },
    { name: "decomposed", errorMessage: "café down", expected: "café down" },
    { name: "control-only", errorMessage: "\n\u0000\t", expected: "Pi model error" },
    {
      name: "multibyte boundary",
      errorMessage: `a${"한".repeat(100)}`,
      expected: `a${"한".repeat(85)}`,
    },
    {
      name: "surrogate boundary",
      errorMessage: `ab${"😀".repeat(70)}`,
      expected: `ab${"😀".repeat(63)}`,
    },
  ])("bounds a $name provider error message as PI_MODEL_ERROR", async ({ errorMessage, expected }) => {
    const sessionId = "session_real_pi_bounded_error_message";
    const original = makeEngine(sessionId);
    const first = await original.step({
      authority: authority(),
      checkpoint: await makeGenesis(original, "turn_real_pi_bounded_error_message"),
    });
    if (first.kind !== "effect_request") throw new Error("expected model request");

    const failure = await makeEngine(sessionId).step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement: successSettlement(
        first.request.requestDigest,
        assistantMessage([], "error", MODEL.id, USAGE, { errorMessage }),
      ),
    });

    expect(failure).toMatchObject({
      kind: "turn_error",
      error: { code: "PI_MODEL_ERROR", message: expected, retryable: false },
    });
    if (failure.kind !== "turn_error") throw new Error("expected turn error");
    expect(new TextEncoder().encode(failure.error.message).byteLength).toBeLessThanOrEqual(256);
    const checkpointPayload = decodeCanonicalCbor(failure.checkpoint.payloadBytes) as {
      readonly coreState?: { readonly messages?: readonly NormalizedValue[] };
    };
    expect(checkpointPayload.coreState?.messages?.at(-1)).toMatchObject({
      role: "assistant",
      stopReason: "error",
      errorMessage: normalizeCanonicalText(errorMessage),
    });
  });
});
