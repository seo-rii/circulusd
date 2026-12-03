import { describe, expect, it } from "vitest";

import {
  applyCapabilityGenerationCommand,
  applyExtensionStateCommand,
  applyUserCommand,
  assertCurrentCapabilityGeneration,
  createCapabilityGenerationState,
  createExtensionState,
  createUserState,
  validateCapabilityGenerationState,
  validateExtensionState,
  validateUserState,
  type CapabilityGenerationAggregateState,
  type CapabilityGenerationRotation,
  type ControlAuthoritySnapshot,
  type ControlCommandReceipt,
  type ExtensionStateAggregateState,
  type UserAggregateState,
} from "../src/control/index.ts";
import { CONTROL_RECEIPT_WINDOW } from "../src/control/validation.ts";

const COMMANDS = CONTROL_RECEIPT_WINDOW + 44;

function authority(
  subjectKind: ControlAuthoritySnapshot["subjectKind"],
  subjectId: string,
  permissions: ControlAuthoritySnapshot["permissions"],
): ControlAuthoritySnapshot {
  return {
    serviceBinding: "state",
    tenantId: "tenant-1",
    actorUserId: "admin-1",
    subjectKind,
    subjectId,
    roles: ["tenant-admin"],
    permissions,
    authorizationGeneration: 4,
    currentAuthorizationGeneration: 4,
    issuedAt: 1,
    expiresAt: 1_000_000,
  };
}

/** Committed sequences of a receipt list. */
const sequences = (receipts: readonly ControlCommandReceipt<unknown>[]) =>
  receipts.map((receipt) => receipt.committedSequence);

const window = (last: number) =>
  Array.from({ length: CONTROL_RECEIPT_WINDOW }, (_, index) =>
    last - CONTROL_RECEIPT_WINDOW + 1 + index);

describe("control cell receipt window", () => {
  it("keeps the newest ExtensionState receipts and loads a state that kept them all", async () => {
    const writer = authority("workspace", "workspace-1", ["extension-state.write"]);
    const command = (index: number, expectedRevision: number) => ({
      kind: "replace_extension_state" as const,
      commandId: `extension-command-${index}`,
      expectedRevision,
      now: 10 + index,
      authority: writer,
      value: { counter: index },
    });
    let state: ExtensionStateAggregateState = createExtensionState({
      tenantId: "tenant-1",
      scopeKind: "workspace",
      scopeId: "workspace-1",
      extensionId: "official/pdf",
      extensionSchemaVersion: 1,
      stateGeneration: 1,
      predecessor: null,
      value: null,
    });
    // Every receipt ever written: the shape a state had before the window.
    const allReceipts: ExtensionStateAggregateState["commandReceipts"] = [];
    for (let index = 1; index <= COMMANDS; index += 1) {
      state = (await applyExtensionStateCommand(state, command(index, state.revision))).state;
      allReceipts.push(structuredClone(state.commandReceipts.at(-1)!));
    }
    expect(state.revision).toBe(COMMANDS);
    expect(sequences(state.commandReceipts)).toEqual(window(COMMANDS));
    // A command inside the window still replays its receipt.
    await expect(applyExtensionStateCommand(state, command(COMMANDS, COMMANDS - 1)))
      .resolves.toMatchObject({ replayed: true, outcome: { revision: COMMANDS } });
    // One outside it can no longer be answered and is not applied again.
    await expect(applyExtensionStateCommand(state, command(1, 0)))
      .rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
    // A command that would have committed inside the window and has no receipt
    // never committed: an ordinary revision conflict.
    await expect(applyExtensionStateCommand(state, command(COMMANDS + 1, COMMANDS - 1)))
      .rejects.toMatchObject({ code: "CONFLICT" });

    // A state stored before the window still loads and replays every receipt;
    // its next command trims it to the window.
    const legacy = { ...structuredClone(state), commandReceipts: allReceipts };
    await expect(validateExtensionState(legacy)).resolves.toBeUndefined();
    await expect(applyExtensionStateCommand(legacy, command(1, 0)))
      .resolves.toMatchObject({ replayed: true, outcome: { revision: 1 } });
    const trimmed = await applyExtensionStateCommand(legacy, command(COMMANDS + 1, COMMANDS));
    expect(sequences(trimmed.state.commandReceipts)).toEqual(window(COMMANDS + 1));
    // A receipt list that does not end at eventSequence is still refused.
    await expect(validateExtensionState({
      ...structuredClone(state),
      commandReceipts: state.commandReceipts.slice(0, -1),
    })).rejects.toMatchObject({ code: "FAILED_PRECONDITION" });
  });

  it("keeps the newest User receipts and loads a state that kept them all", async () => {
    const owner: ControlAuthoritySnapshot = {
      ...authority("user", "user-1", ["user.quota.write", "user.read"]),
      roles: ["tenant-admin"],
    };
    const command = (index: number, expectedRevision: number) => ({
      kind: "set_quota_profile" as const,
      commandId: `user-command-${index}`,
      expectedRevision,
      now: 10 + index,
      authority: owner,
      quotaProfile: `profile-${index}`,
    });
    let state: UserAggregateState = createUserState({
      userId: "user-1",
      tenantId: "tenant-1",
      defaultExtensions: [],
      defaultExecutionBackend: "nsjail",
      preferredAgentIsolation: null,
      modelConfiguration: null,
      mcpConfiguration: [],
      quotaProfile: "standard",
    });
    const allReceipts: UserAggregateState["commandReceipts"] = [];
    for (let index = 1; index <= COMMANDS; index += 1) {
      state = (await applyUserCommand(state, command(index, state.revision))).state;
      allReceipts.push(structuredClone(state.commandReceipts.at(-1)!));
    }
    expect(sequences(state.commandReceipts)).toEqual(window(COMMANDS));
    await expect(applyUserCommand(state, command(1, 0)))
      .rejects.toMatchObject({ code: "FAILED_PRECONDITION" });

    const legacy = { ...structuredClone(state), commandReceipts: allReceipts };
    await expect(validateUserState(legacy)).resolves.toBeUndefined();
    const trimmed = await applyUserCommand(legacy, command(COMMANDS + 1, COMMANDS));
    expect(sequences(trimmed.state.commandReceipts)).toEqual(window(COMMANDS + 1));
  });

  it("keeps rotating a capability generation with a bounded history", async () => {
    const rotator = authority("workspace", "workspace-1", ["generation.read", "generation.rotate"]);
    const command = (index: number, expectedRevision: number) => ({
      kind: "rotate_capability_generation" as const,
      commandId: `rotation-${index}`,
      expectedRevision,
      now: 100 + index,
      authority: rotator,
      nextGeneration: 7 + index,
      reason: "scheduled rotation",
    });
    let state: CapabilityGenerationAggregateState = createCapabilityGenerationState({
      tenantId: "tenant-1",
      subjectKind: "workspace",
      subjectId: "workspace-1",
      generationKind: "workspace-security",
      initialGeneration: 7,
    });
    const allReceipts: CapabilityGenerationAggregateState["commandReceipts"] = [];
    const allHistory: CapabilityGenerationRotation[] = [];
    for (let index = 1; index <= COMMANDS; index += 1) {
      state = (await applyCapabilityGenerationCommand(state, command(index, state.revision))).state;
      allReceipts.push(structuredClone(state.commandReceipts.at(-1)!));
      allHistory.push(structuredClone(state.history.at(-1)!));
    }
    expect(state.currentGeneration).toBe(7 + COMMANDS);
    expect(sequences(state.commandReceipts)).toEqual(window(COMMANDS));
    expect(state.history.map((rotation) => rotation.generation))
      .toEqual(window(COMMANDS).map((sequence) => 7 + sequence));
    expect(() => assertCurrentCapabilityGeneration(
      state,
      7 + COMMANDS,
      authority("workspace", "workspace-1", ["generation.read"]),
      200,
    )).not.toThrow();
    await expect(applyCapabilityGenerationCommand(state, command(1, 0)))
      .rejects.toMatchObject({ code: "FAILED_PRECONDITION" });

    const legacy = {
      ...structuredClone(state),
      history: allHistory,
      commandReceipts: allReceipts,
    };
    expect(() => validateCapabilityGenerationState(legacy)).not.toThrow();
    const trimmed = await applyCapabilityGenerationCommand(
      legacy,
      command(COMMANDS + 1, COMMANDS),
    );
    expect(sequences(trimmed.state.commandReceipts)).toEqual(window(COMMANDS + 1));
    expect(trimmed.state.history).toHaveLength(CONTROL_RECEIPT_WINDOW);
    // History and receipts must still cover the same rotations.
    expect(() => validateCapabilityGenerationState({
      ...structuredClone(state),
      history: state.history.slice(1),
    })).toThrowError(expect.objectContaining({ code: "FAILED_PRECONDITION" }));
  });
});
