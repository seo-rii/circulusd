import assert from "node:assert/strict";
import { test } from "node:test";

import { frontend } from "./support/frontend.mjs";

const settle = () => new Promise((resolve) => setImmediate(resolve));
const retry = (app) => app.ui.retryTurn.listeners.get("click")();

function event(app, type, turnId, data, id) {
  app.streams.at(-1).emit({ id, type, sessionId: app.state.sessionId, turnId, at: Date.now(), data }, String(id));
}

test("a pending submission owns its bubble and blocks another Enter until acceptance", async () => {
  const app = frontend();
  app.select("sess_same");
  const first = app.submit("first prompt");
  const request = app.requests.shift();
  const bubble = app.state.pendingUserBubble;
  assert.equal(app.ui.send.disabled, true);

  app.ui.prompt.value = "second prompt";
  app.ui.prompt.listeners.get("keydown")({ key: "Enter", preventDefault() {} });
  assert.equal(app.requests.length, 0, "Enter must not start a second request while acceptance is pending");
  assert.equal(app.state.pendingUserBubble, bubble);
  assert.equal(app.ui.prompt.value, "second prompt", "blocked submission keeps the next prompt in the composer");

  event(app, "turn.accepted", "turn_first", { prompt: "first prompt" }, 1);
  app.respond(request, { turnId: "turn_first" }, 202);
  await first;
  assert.equal(app.state.userBubbles.get("turn_first"), bubble);
  assert.equal(app.state.activeTurnId, "turn_first");
  assert.equal(app.ui.abort.disabled, false);
  assert.equal(app.ui.send.disabled, true);
  assert.deepEqual(app.ui.messages.children.filter((element) => element.className === "bubble user").map((element) => element.textContent), ["first prompt"]);

  event(app, "turn.completed", "turn_first", { message: { text: "done" }, steps: 1 }, 2);
  assert.equal(app.ui.send.disabled, false);
  const second = app.submitPrompt();
  const secondRequest = app.requests.shift();
  assert.match(secondRequest.init.body, /second prompt/);
  app.respond(secondRequest, { turnId: "turn_second" }, 202);
  await second;
  assert.equal(app.state.activeTurnId, "turn_second");
});

test("a terminal event before acceptance keeps pending ownership until the response settles", async () => {
  const app = frontend();
  app.select("sess_fast");
  const submission = app.submit("first prompt");
  const request = app.requests.shift();
  event(app, "turn.accepted", "turn_first", { prompt: "first prompt" }, 1);
  event(app, "turn.completed", "turn_first", { message: { text: "done" }, steps: 1 }, 2);
  const blocked = app.submit("second prompt");
  assert.equal(app.requests.length, 0, "the unresolved first response still owns the pending submission");
  await blocked;
  assert.equal(app.ui.send.disabled, true);
  app.respond(request, { turnId: "turn_first" }, 202);
  await submission;
  assert.equal(app.state.activeTurnId, null);
  assert.equal(app.ui.send.disabled, false);
  const next = app.submitPrompt();
  app.respond(app.requests.shift(), { turnId: "turn_second" }, 202);
  await next;
  assert.equal(app.state.activeTurnId, "turn_second");
});

test("a failed POST after SSE acceptance preserves the active turn and Abort control", async () => {
  const app = frontend();
  app.select("sess_same");
  const submission = app.submit("first prompt");
  const request = app.requests.shift();
  const bubble = app.state.pendingUserBubble;
  event(app, "turn.accepted", "turn_first", { prompt: "first prompt" }, 1);
  app.respond(request, { error: { message: "response failed" } }, 500);
  await submission;
  assert.equal(app.ui.retryTurn.hidden, true);
  assert.equal(app.ui.turnStatus.textContent, "");
  assert.doesNotMatch(app.ui.messages.textContent, /response failed/);
  assert.equal(app.state.userBubbles.get("turn_first"), bubble);
  assert.equal(app.state.activeTurnId, "turn_first");
  assert.equal(app.ui.abort.disabled, false);
  assert.equal(app.ui.send.disabled, true);
  event(app, "turn.completed", "turn_first", { message: { text: "done" }, steps: 1 }, 2);
  assert.equal(app.ui.send.disabled, false);
});

test("a stalled acceptance body releases Send and allows a same-key retry without losing the next draft", async () => {
  const app = frontend();
  await app.create("A");
  const submission = app.submit("hello");
  const first = app.requests.shift();
  const bubble = app.state.pendingUserBubble;
  const { signal } = first.init;
  first.resolve({
    ok: true,
    status: 202,
    text: () => new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason))),
  });
  await settle();
  app.ui.prompt.value = "my next draft";
  assert.deepEqual(app.timers.map(({ delay }) => delay), [30_000]);
  app.timers.shift().run();
  await submission;
  assert.equal(signal.aborted, true);
  assert.equal(app.requests.length, 0, "never replay automatically");
  assert.equal(app.ui.send.disabled, false);
  assert.equal(app.ui.retryTurn.hidden, false);
  assert.match(app.ui.turnStatus.textContent, /시간/);

  retry(app);
  retry(app);
  assert.equal(app.requests.length, 1);
  const replay = app.requests.shift();
  assert.equal(replay.url, first.url);
  assert.ok(first.init.headers["idempotency-key"]);
  assert.equal(replay.init.headers["idempotency-key"], first.init.headers["idempotency-key"]);
  assert.equal(replay.init.body, first.init.body);
  assert.equal(app.ui.send.disabled, true);
  event(app, "turn.accepted", "turn_A", { prompt: "hello" }, 1);
  event(app, "turn.completed", "turn_A", { message: { text: "ok" } }, 2);
  app.respond(replay, { sessionId: "A", turnId: "turn_A", replayed: true }, 202);
  await settle();
  assert.equal(app.ui.prompt.value, "my next draft");
  assert.equal(app.state.userBubbles.get("turn_A"), bubble);
  assert.equal(app.ui.messages.children.length, 2);
  assert.equal(app.ui.retryTurn.hidden, true);
  assert.equal(app.ui.send.disabled, false);
  assert.equal(app.timers.length, 0);
});

test("late SSE acceptance withdraws the retry and adopts the unconfirmed bubble", async () => {
  const app = frontend();
  await app.create("A");
  const submission = app.submit("hello");
  const bubble = app.state.pendingUserBubble;
  app.requests.shift().reject(new TypeError("offline"));
  await submission;
  assert.equal(app.ui.retryTurn.hidden, false);
  event(app, "turn.accepted", "turn_A", { prompt: "hello" }, 1);
  assert.equal(app.state.userBubbles.get("turn_A"), bubble);
  assert.equal(app.ui.messages.children.length, 2);
  assert.equal(app.ui.turnStatus.textContent, "");
  assert.equal(app.ui.retryTurn.hidden, true);
  event(app, "turn.completed", "turn_A", {}, 2);
  retry(app);
  assert.equal(app.requests.length, 0);
});

test("a replay of a previous identical prompt cannot adopt the current submission", async () => {
  const app = frontend();
  app.location.hash = "#saved";
  const navigation = app.resumeOrCreate();
  app.respond(app.requests.shift(), {
    sessionId: "saved", runtimeRevisionDigest: "sha256:r", lastEventId: 2, activeTurnId: null,
  });
  await navigation;
  const submission = app.submit("same");
  const bubble = app.state.pendingUserBubble;
  event(app, "turn.accepted", "old", { prompt: "same" }, 1);
  assert.notEqual(app.state.userBubbles.get("old"), bubble);
  assert.equal(app.ui.abort.disabled, true);
  event(app, "turn.completed", "old", {}, 2);
  app.requests.shift().reject(new Error("offline"));
  await submission;
  assert.equal(app.ui.retryTurn.hidden, false);
  event(app, "turn.accepted", "current", { prompt: "same" }, 3);
  assert.equal(app.state.userBubbles.get("current"), bubble);
  assert.equal(app.ui.retryTurn.hidden, true);
});

test("bad acceptances never lock the composer or rotate the key for an identical retry", async () => {
  const app = frontend();
  await app.create("A");
  const keys = new Set();
  for (const body of [null, {}, { turnId: "../bad" }, { sessionId: "B", turnId: "turn_B" }, { status: "failed", turnId: "A" }]) {
    const submission = app.submit("hello");
    const request = app.requests.shift();
    keys.add(request.init.headers["idempotency-key"]);
    app.respond(request, body, 202);
    await submission;
    assert.equal(app.state.activeTurnId, null);
    assert.equal(app.ui.send.disabled, false);
    assert.equal(app.ui.retryTurn.hidden, false);
  }
  assert.equal(keys.size, 1);
  assert.equal(app.ui.messages.children.length, 1);
  const next = app.submit("different");
  const request = app.requests.shift();
  assert.equal(keys.has(request.init.headers["idempotency-key"]), false);
  app.respond(request, { turnId: "turn_new" }, 202);
  await next;
  assert.equal(app.state.activeTurnId, "turn_new");
});

test("a retry cannot cross session navigation or be revived in another view", async () => {
  const app = frontend();
  await app.create("A");
  const submission = app.submit();
  app.requests.shift().reject(new Error("offline"));
  await submission;
  app.navigate("#B");
  const lookup = app.requests.shift();
  assert.equal(app.ui.retryTurn.disabled, true);
  retry(app);
  app.respond(lookup, { sessionId: "B", runtimeRevisionDigest: "sha256:B" });
  await settle();
  assert.equal(app.ui.retryTurn.hidden, true);
  retry(app);
  assert.equal(app.requests.length, 0);
});

test("a rejected pending submission releases the composer for a normal retry", async () => {
  const app = frontend();
  app.select("sess_same");
  const submission = app.submit("first prompt");
  app.respond(app.requests.shift(), { error: { message: "request failed" } }, 500);
  await submission;
  assert.equal(app.state.pendingUserBubble, null);
  assert.equal(app.state.activeTurnId, null);
  assert.equal(app.ui.send.disabled, false);
  const retry = app.submit("retry prompt");
  app.respond(app.requests.shift(), { turnId: "turn_retry" }, 202);
  await retry;
  assert.equal(app.state.activeTurnId, "turn_retry");
});

test("a stale submission cannot release a new view's pending submission", async () => {
  const app = frontend();
  app.select("sess_old");
  const oldSubmission = app.submit("old prompt");
  const oldRequest = app.requests.shift();
  const creation = app.newSession();
  app.respond(app.requests.shift(), { sessionId: "sess_new", runtimeRevisionDigest: "sha256:new" });
  await creation;
  const currentSubmission = app.submit("current prompt");
  const currentRequest = app.requests.shift();
  const currentBubble = app.state.pendingUserBubble;
  app.respond(oldRequest, { error: { message: "old response failed" } }, 500);
  await oldSubmission;
  assert.equal(app.state.pendingUserBubble, currentBubble);
  assert.equal(app.ui.send.disabled, true);
  app.respond(currentRequest, { turnId: "turn_current" }, 202);
  await currentSubmission;
  assert.equal(app.state.userBubbles.get("turn_current"), currentBubble);
  assert.equal(app.state.activeTurnId, "turn_current");
  assert.equal(app.ui.abort.disabled, false);
});
