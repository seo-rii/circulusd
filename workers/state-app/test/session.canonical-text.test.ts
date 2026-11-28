import { digestBytes } from "@circulusd/protocol-types";
import { describe, expect, it } from "vitest";

import { validatedBoundedValue } from "../src/control/validation.ts";
import { SessionHistoryIndex, emptySessionHistoryIndexRoot } from "../src/host/session-history-index.ts";
import { identifier } from "../src/native-storage/codec.ts";
import { NativeStorageError } from "../src/native-storage/types.ts";
import { brokerIdentifier } from "../src/session/broker-validation.ts";
import {
  applySessionCommand, assertSessionInvariants, createSessionState,
  planSessionHistoryReads, turnInputDigest, type SessionAggregateState, type SessionCommand,
} from "../src/session/index.ts";
import { RestartableDurableStorage } from "./support/restartable-durable-storage.ts";

// Canonical text is NFC pinned to Unicode 15.0.0. U+105D2 is unassigned there,
// so the pair stays decomposed, although a Unicode 16 or later runtime NFC
// (Node.js 22 and workerd) composes it into U+105C9.
const todhri = "\u{105D2}\u0307";
const rejected = {
  decomposed: "e\u0301",
  // Go rejects text with more than 30 consecutive non-starters, even in NFC.
  nonStarters: `\u00e1${"\u0301".repeat(30)}`,
};
// The normalizer rejects the non-starter run before the NFC check sees it.
const noncanonical = /NFC|non-NFC|more than 30 consecutive non-starters/;
const digest = (character: string) => `sha256:${character.repeat(64)}` as const;

function newSession(): SessionAggregateState {
  return createSessionState({
    sessionId: "session", tenantId: "tenant", userId: "user", workspaceId: "workspace",
    runtimeRevisionDigest: digest("1"), policySnapshotDigest: digest("2"), emergencyOverlayDigest: digest("3"),
    engineKind: "low-level", adapterAbiVersion: 1, checkpointSchemaVersion: 1,
    placementGeneration: 1, sandboxGeneration: 1, authorizationGeneration: 1,
  });
}

describe("state-app canonical text checks use the pinned NFC", () => {
  it("plans history lookups only for canonical identifiers", () => {
    const plan = (id: string) => planSessionHistoryReads(newSession(), {
      kind: "enqueue_turn", commandId: id, turnId: id, expectedEventSequence: 0,
    } as unknown as SessionCommand);
    expect(plan(todhri)).toMatchObject({ commandId: todhri, turnId: todhri });
    for (const value of Object.values(rejected)) expect(plan(value)).toEqual({});
  });

  it("validates canonical strings in Session state", async () => {
    const input = { message: todhri };
    const payloadBytes = new TextEncoder().encode("genesis");
    const admitted = await applySessionCommand(newSession(), {
      kind: "enqueue_turn",
      commandId: "enqueue",
      expectedEventSequence: 0,
      transactionTime: 1_700_000_000_000,
      turnId: "turn",
      input,
      inputDigest: await turnInputDigest(input),
      genesisCheckpoint: {
        kind: "genesis", engineKind: "low-level", adapterAbiVersion: 1, checkpointSchemaVersion: 1,
        runtimeRevisionDigest: digest("1"), sessionId: "session", turnId: "turn", checkpointSequence: 0,
        predecessorDigest: null, payloadEncoding: "opaque-v1", payloadBytes, payloadDigest: await digestBytes(payloadBytes),
      },
      turnLeaseGeneration: 1,
      leaseExpiresAt: 1_900_000_000_000,
    } as unknown as SessionCommand);
    // The state validator checks inline input, which this test supplies in
    // place of the payload reference.
    const inline = (value: unknown) => {
      const state = structuredClone(admitted.state);
      Reflect.deleteProperty(state.activeTurn!, "inputRef");
      Reflect.set(state.activeTurn!, "input", value);
      return state;
    };
    expect(() => assertSessionInvariants(inline(input))).not.toThrow();
    for (const value of Object.values(rejected)) {
      expect(() => assertSessionInvariants(inline({ message: value })), value).toThrow(noncanonical);
      expect(() => assertSessionInvariants(inline({ [value]: "message" })), value).toThrow(noncanonical);
    }
  });

  it("validates broker identifiers", () => {
    expect(() => brokerIdentifier(todhri, "id")).not.toThrow();
    for (const value of Object.values(rejected)) {
      expect(() => brokerIdentifier(value, "id"), value).toThrow(/canonical bounded identifier/);
    }
  });

  it("validates control values and their field names", () => {
    expect(validatedBoundedValue({ [todhri]: todhri }, "value", 1024)).toEqual({ [todhri]: todhri });
    for (const value of Object.values(rejected)) {
      expect(() => validatedBoundedValue({ name: value }, "value", 1024), value).toThrow(noncanonical);
      expect(() => validatedBoundedValue({ [value]: "name" }, "value", 1024), value).toThrow(noncanonical);
    }
  });

  it("validates native storage identifiers", () => {
    expect(identifier(todhri)).toBe(todhri);
    for (const value of Object.values(rejected)) {
      expect(() => identifier(value), value).toThrow(NativeStorageError);
    }
  });

  it("validates Session history index keys", async () => {
    const storage = new RestartableDurableStorage();
    await storage.transaction(async (transaction) => {
      expect(await new SessionHistoryIndex(transaction, emptySessionHistoryIndexRoot()).get(todhri)).toBeNull();
      for (const value of Object.values(rejected)) {
        await expect(new SessionHistoryIndex(transaction, emptySessionHistoryIndexRoot()).get(value), value)
          .rejects.toThrow(/invalid Session history index key/);
      }
    });
  });
});
