import assert from "node:assert/strict";
import { getEventListeners } from "node:events";
import { test } from "node:test";

import { buildAdapterConfiguration, engineIdentity, runtimeRevisionDigest } from "../src/agent-config.ts";
import { MockModelProvider, type ModelCompletionInput, type ModelProvider } from "../src/providers/index.ts";
import { Session, type SessionEvent } from "../src/session.ts";
import { createToolDefinitions, type ToolDefinition } from "../src/tools.ts";
import { createTurnRuntime, runTurn } from "../src/turn-runner.ts";

function fixture(extra: readonly ToolDefinition[] = []) {
  const provider = new MockModelProvider({ deltaDelayMs: 0 });
  const tools = createToolDefinitions(extra);
  const configuration = buildAdapterConfiguration(provider.configuration, tools);
  const digest = runtimeRevisionDigest(configuration);
  const runtime = createTurnRuntime({
    provider, tools, configuration,
    identity: (sessionId) => engineIdentity(sessionId, digest),
    historyInjection: true,
  });
  return { runtime, session: new Session(digest) };
}

test("engine setup failure releases the active turn and records one terminal event", async () => {
  const { runtime, session } = fixture();
  const turn = session.beginTurn("first");
  await runTurn(session, turn, {
    ...runtime,
    identity: () => { throw new Error("bad engine identity"); },
  });
  assert.equal(session.activeTurn, null);
  assert.equal(turn.status, "failed");
  assert.deepEqual(turn.error, { code: "TURN_RUNNER_FAILED", message: "bad engine identity" });
  assert.deepEqual(session.events.map(({ type }) => type), ["turn.failed"]);
  assert.deepEqual(session.transcript, []);
  const next = session.beginTurn("try again");
  await runTurn(session, next, runtime);
  assert.equal(next.status, "completed");
  assert.equal(getEventListeners(next.controller.signal, "abort").length, 0);
});

test("abort releases a stalled model and fences off its late stream and result", { timeout: 5_000 }, async () => {
  const { runtime, session } = fixture();
  const started = Promise.withResolvers<ModelCompletionInput>();
  const release = Promise.withResolvers<void>();
  const provider: ModelProvider = {
    configuration: runtime.provider.configuration,
    describe: () => runtime.provider.describe(),
    async complete(input) {
      started.resolve(input);
      await release.promise; // Deliberately ignores the signal.
      return runtime.provider.complete({ ...input, signal: new AbortController().signal });
    },
  };
  const events: SessionEvent[] = [];
  session.subscribe((event) => events.push(event));
  const turn = session.beginTurn("echo stale");
  const pending = runTurn(session, turn, { ...runtime, provider });
  const input = await started.promise;
  turn.controller.abort();
  input.onDelta("during abort");
  await pending;
  assert.equal(turn.status, "aborted");
  assert.equal(session.activeTurn, null);
  assert.deepEqual(session.transcript, []);
  assert.equal(getEventListeners(turn.controller.signal, "abort").length, 0);
  const next = session.beginTurn("echo fresh");
  input.onDelta("late delta");
  input.onThinking?.("late reasoning");
  release.resolve();
  await runTurn(session, next, runtime);
  assert.equal(next.status, "completed");
  assert.deepEqual(session.transcript.map(({ turnId }) => turnId), [next.turnId, next.turnId]);
  const previous = events.filter(({ turnId, type }) => turnId === turn.turnId && type !== "checkpoint");
  assert.deepEqual(previous.map(({ type }) => type), ["turn.accepted", "model.started", "model.settled", "turn.aborted"]);
  assert.equal((previous[2]!.data as { outcome: string }).outcome, "interrupted_unknown");
});

for (const boundary of ["model.started", "tool.started"]) {
  test(`abort at ${boundary} prevents dispatch`, async () => {
    let toolsRun = 0;
    let modelsRun = 0;
    const { runtime, session } = fixture([{
      name: "record",
      description: "Record a call",
      parameters: { type: "object", properties: {} },
      replayPolicy: "never",
      run() { toolsRun += 1; return "ran"; },
    }]);
    const provider: ModelProvider = {
      configuration: runtime.provider.configuration,
      describe: () => runtime.provider.describe(),
      complete(input) { modelsRun += 1; return runtime.provider.complete(input); },
    };
    const turn = session.beginTurn("/tool record {}");
    session.subscribe(({ type }) => {
      if (type === boundary) turn.controller.abort();
    });
    await runTurn(session, turn, { ...runtime, provider });
    assert.equal(turn.status, "aborted");
    assert.equal(modelsRun, boundary === "model.started" ? 0 : 1);
    assert.equal(toolsRun, 0);
    assert.equal(session.events.at(-1)?.type, "turn.aborted");
  });
}
