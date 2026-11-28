import { digestStructuredValue, encodeCanonicalCbor } from "@circulusd/protocol-types";
import { describe, expect, it } from "vitest";

import { decodeCanonicalCheckpointPayload } from "../src/codec.ts";
import { PiGenesisGenerator, type PiGenesisRequest } from "../src/genesis.ts";
import {
  LowLevelPiAgentEngine,
  createOpaqueTurnAuthority,
  createPiAgentCoreFactory,
} from "../src/index.ts";
import { boundedIdentifier } from "../src/validation.ts";
import { CONFIGURATION, REVISION, SCOPE, environment } from "./genesis-fixtures.ts";
import { genesis, identity, scriptedCore, successSettlement } from "./helpers.ts";

// U+105D2 U+0307 is canonical under the pinned Unicode 15.0.0 NFC, but a
// Unicode 16.0.0 or later runtime normalizer composes it to U+105C9. These
// cases only tell the pinned and runtime normalizers apart on such a runtime.
const TODHRI_DECOMPOSED = "\u{105D2}\u0307";
const authority = () => createOpaqueTurnAuthority(new Uint8Array([7]));

async function genesisRequest(content: string): Promise<PiGenesisRequest> {
  const input = { messages: [{ role: "user", content }] };
  return { ...SCOPE, turnId: `turn_${"A".repeat(26)}`,
    runtime: { runtimeRevisionDigest: REVISION, engineKind: "low-level", adapterAbiVersion: 2, checkpointSchemaVersion: 2 },
    input, inputDigest: await digestStructuredValue("circulusd.session.turn-input", 1, input) };
}

describe("canonical text pinned to Unicode 15.0.0 NFC", () => {
  it("reads checkpoint text that is canonical under the pinned normalizer", () => {
    const value = { text: `x${TODHRI_DECOMPOSED}`, [TODHRI_DECOMPOSED]: "key" };
    const bytes = encodeCanonicalCbor(value);

    expect(decodeCanonicalCheckpointPayload(bytes, bytes.byteLength)).toEqual(value);
  });

  it("still rejects checkpoint text that is not NFC", () => {
    // CBOR text "e" U+0301, which NFC composes to U+00E9.
    const bytes = Uint8Array.from([0x63, 0x65, 0xcc, 0x81]);

    expect(() => decodeCanonicalCheckpointPayload(bytes, bytes.byteLength)).toThrowError(
      expect.objectContaining({
        code: "INVALID_CHECKPOINT",
        message: "checkpoint CBOR text is not NFC",
      }),
    );
  });

  it("resumes from a checkpoint that holds such text in a tool result", async () => {
    const core = scriptedCore((_context, call) => {
      if (call === 3) {
        return { kind: "turn_complete", state: { phase: "done" }, result: { ok: true } };
      }
      return {
        kind: "tool_requests",
        state: { phase: "tools" },
        requests: ["first", "second"].map((operation) => ({
          service: "external-tool" as const,
          operation,
          replayPolicy: "idempotency-key" as const,
          payload: {},
        })),
      };
    });
    const engine = new LowLevelPiAgentEngine(identity("session_pinned_nfc"), core.factory);

    const first = await engine.step({ authority: authority(), checkpoint: await genesis(engine) });
    if (first.kind !== "effect_request") throw new Error("expected first request");
    const second = await engine.step({
      authority: authority(),
      checkpoint: first.checkpoint,
      settlement: successSettlement(first.request.requestDigest, { text: TODHRI_DECOMPOSED }),
    });
    if (second.kind !== "effect_request") throw new Error("expected second request");
    const complete = await engine.step({
      authority: authority(),
      checkpoint: second.checkpoint,
      settlement: successSettlement(second.request.requestDigest, { ok: true }),
    });

    expect(complete.kind).toBe("turn_complete");
    expect(core.contexts.at(-1)?.input).toMatchObject({
      kind: "tool_settlements",
      results: [
        { settlement: { kind: "success", result: { text: TODHRI_DECOMPOSED } } },
        { settlement: { kind: "success", result: { ok: true } } },
      ],
    });
  });

  it("admits a genesis message that is canonical under the pinned normalizer", async () => {
    const generator = await PiGenesisGenerator.create(await environment());
    const result = await generator.createGenesis(await genesisRequest(TODHRI_DECOMPOSED));
    const engine = new LowLevelPiAgentEngine({ sessionId: SCOPE.sessionId, runtimeRevisionDigest: REVISION,
      adapterAbiVersion: 2, checkpointSchemaVersion: 2 }, createPiAgentCoreFactory(CONFIGURATION));

    await expect(engine.step({ authority: authority(), checkpoint: result.checkpoint })).resolves.toMatchObject({
      kind: "effect_request",
      request: { payload: { context: { messages: [{ role: "user", content: TODHRI_DECOMPOSED }] } } },
    });
    await expect(generator.createGenesis(await genesisRequest("e\u0301"))).rejects.toThrow(
      "invalid Pi genesis request",
    );
  });

  it("accepts identifiers by the pinned normalizer", () => {
    const identifier = `tool${TODHRI_DECOMPOSED}`;

    expect(boundedIdentifier(identifier, "identifier", "INVALID_CONTEXT")).toBe(identifier);
    expect(() => boundedIdentifier("e\u0301", "identifier", "INVALID_CONTEXT")).toThrowError(
      expect.objectContaining({ code: "INVALID_CONTEXT" }),
    );
  });
});
