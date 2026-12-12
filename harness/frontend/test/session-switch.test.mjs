import assert from "node:assert/strict";
import test from "node:test";
import { frontend } from "./support/frontend.mjs";

const settle = () => new Promise((resolve) => setImmediate(resolve));
const session = (sessionId) => ({ sessionId, runtimeRevisionDigest: `sha256:${sessionId}` });
const missing = { error: { code: "SESSION_NOT_FOUND", message: "session removed" } };
const click = (button) => button.listeners.get("click")();

for (const status of [503, 404, null, 200]) {
  test(`a failed initial lookup (${status ?? "offline"}) preserves the hash for retry`, async () => {
    const app = frontend();
    app.location.hash = "#saved";
    const loading = app.resumeOrCreate();
    const lookup = app.requests.shift();
    assert.equal(lookup.url, "/v1/sessions/saved");
    if (status === null) lookup.reject(new TypeError("offline"));
    else app.respond(lookup, status === 200 ? session("wrong") : { error: { message: "proxy error" } }, status);
    await settle();
    assert.equal(app.requests.length, 0, "only a confirmed missing session should trigger creation");
    await loading;
    assert.equal(app.location.hash, "#saved");
    assert.equal(app.state.sessionId, null);
    assert.equal(app.streams.length, 0);
    assert.equal(app.ui.send.disabled, true);
    assert.equal(app.ui.retrySession.hidden, false);
    click(app.ui.retrySession);
    const retry = app.requests.shift();
    assert.equal(retry.url, lookup.url);
    app.respond(retry, session("saved"));
    await settle();
    assert.equal(app.state.sessionId, "saved");
    assert.equal(app.ui.retrySession.hidden, true);
    assert.equal(app.ui.sessionStatus.textContent, "");
    assert.equal(app.ui.send.disabled, false);
  });
}

for (const stall of ["lookup headers", "creation body"]) {
  test(`a timeout waiting for ${stall} preserves the current chat and allows retry`, async () => {
    const app = frontend();
    await app.create("A");
    const source = app.state.source;
    const lookup = stall === "lookup headers";
    if (lookup) app.location.hash = "#B";
    const pending = lookup ? app.resumeOrCreate() : app.newSession();
    const request = app.requests.shift();
    const { signal } = request.init;
    assert.equal(signal?.aborted, false);
    if (lookup) {
      signal.addEventListener("abort", () => request.reject(signal.reason));
    } else {
      request.resolve({
        ok: true,
        status: 201,
        text: () => new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason))),
      });
      await settle();
    }
    assert.deepEqual(app.timers.map(({ delay }) => delay), [30_000]);
    app.timers.shift().run();
    await pending;
    assert.equal(signal.aborted, true);
    assert.equal(app.state.source, source);
    assert.equal(source.closed, false);
    assert.equal(app.location.hash, lookup ? "#B" : "#A");
    assert.equal(app.ui.newSession.disabled, false);
    assert.equal(app.ui.send.disabled, lookup);
    assert.equal(app.ui.retrySession.hidden, false);
    click(app.ui.retrySession);
    const retry = app.requests.shift();
    assert.equal(retry.url, request.url);
    app.respond(retry, session("B"));
    await settle();
    assert.equal(app.state.sessionId, "B");
    assert.equal(app.timers.length, 0);
  });
}

test("a confirmed missing session creates a replacement", async () => {
  const app = frontend();
  app.location.hash = "#gone";
  const pending = app.resumeOrCreate();
  app.respond(app.requests.shift(), missing, 404);
  await settle();
  const create = app.requests.shift();
  assert.equal(create.url, "/v1/sessions");
  assert.equal(create.init.method, "POST");
  app.respond(create, session("replacement"), 201);
  await pending;
  assert.equal(app.location.hash, "#replacement");
  assert.equal(app.streams[0].url, "/v1/sessions/replacement/events");
});

test("creation keeps the old conversation live until the replacement can take over", async () => {
  const app = frontend();
  await app.create("A");
  const source = app.state.source;
  source.emit({ id: 1, type: "turn.accepted", turnId: "turn_A", data: { prompt: "keep me" } });
  const user = app.ui.messages.children[0];
  const epoch = app.state.viewEpoch;
  click(app.ui.newSession);
  assert.equal(app.ui.newSession.disabled, true);
  assert.ok(app.ui.sessionStatus.textContent);
  assert.equal(source.closed, false);
  assert.equal(app.state.viewEpoch, epoch);
  assert.equal(app.ui.abort.disabled, false);
  source.emit({ id: 2, type: "turn.completed", turnId: "turn_A", data: { message: { text: "done" } } });
  assert.equal(app.ui.send.disabled, true);
  await app.submit("keep this draft");
  assert.equal(app.requests.length, 1);
  app.respond(app.requests.shift(), { error: { message: "no slots" } }, 503);
  await settle();
  assert.equal(app.ui.messages.children[0], user);
  assert.match(app.ui.messages.textContent, /done/);
  assert.equal(app.state.source, source);
  assert.equal(source.closed, false);
  assert.equal(app.state.sessionId, "A");
  assert.equal(app.location.hash, "#A");
  assert.equal(app.state.lastEventId, 2);
  assert.equal(app.ui.prompt.value, "keep this draft");
  assert.equal(app.ui.send.disabled, false);
  assert.equal(app.ui.newSession.disabled, false);
  assert.equal(app.ui.retrySession.hidden, false);
  assert.match(app.ui.sessionStatus.textContent, /no slots/);

  click(app.ui.retrySession);
  click(app.ui.retrySession);
  click(app.ui.newSession);
  assert.equal(app.requests.length, 1, "duplicate clicks must not create sessions");
  app.respond(app.requests.shift(), session("B"), 201);
  await settle();
  assert.equal(source.closed, true);
  assert.equal(app.location.hash, "#B");
  assert.equal(app.ui.messages.children.length, 0);
  assert.equal(app.state.lastEventId, 0);
  assert.equal(app.ui.retrySession.hidden, true);
  assert.equal(app.streams.length, 2);
});

test("returning to the visible hash cancels a pending switch and preserves turn ownership", async () => {
  const app = frontend();
  await app.create("A");
  const submission = app.submit();
  const turn = app.requests.shift();
  const source = app.state.source;
  app.navigate("#B");
  const lookup = app.requests.shift();
  app.navigate("#A");
  app.respond(lookup, missing, 404);
  app.respond(turn, { turnId: "turn_A" });
  await submission;
  await settle();
  assert.equal(app.state.activeTurnId, "turn_A");
  assert.equal(app.ui.abort.disabled, false);
  assert.equal(app.ui.newSession.disabled, false);
  assert.equal(app.requests.length, 0);
  assert.equal(app.state.source, source);
  assert.equal(source.closed, false);
  assert.equal(app.location.hash, "#A");
});

test("a late stream probe cannot supersede a user-initiated switch", async () => {
  const app = frontend();
  await app.create("A");
  const source = app.state.source;
  source.onerror();
  const probe = app.requests.shift();
  app.navigate("#B");
  const lookup = app.requests.shift();
  app.respond(probe, missing, 404);
  await settle();
  assert.equal(app.requests.length, 0);
  assert.equal(source.closed, false);
  app.respond(lookup, session("B"));
  await settle();
  assert.equal(app.state.sessionId, "B");
  assert.equal(source.closed, true);
});

test("a failed navigation keeps the requested hash and the displayed conversation distinct", async () => {
  const app = frontend();
  await app.create("A");
  const source = app.state.source;
  app.navigate("#B");
  app.respond(app.requests.shift(), { error: { message: "busy" } }, 503);
  await settle();
  assert.equal(app.location.hash, "#B");
  assert.equal(app.ui.currentSession.href, "#A");
  assert.equal(app.ui.currentSession.hidden, false);
  assert.equal(source.closed, false);
  assert.equal(app.ui.sessionId.textContent, "A");
  assert.equal(app.ui.send.disabled, true);
  await app.submit("for B");
  assert.equal(app.requests.length, 0, "Enter must not send a draft to A");

  click(app.ui.retrySession);
  const lookup = app.requests.shift();
  assert.equal(lookup.url, "/v1/sessions/B");
  app.respond(lookup, session("B"));
  await settle();
  assert.equal(app.state.sessionId, "B");
  assert.equal(app.ui.send.disabled, false);
  assert.equal(app.ui.currentSession.hidden, true);
  assert.equal(source.closed, true);
});

test("late capabilities do not issue a duplicate request after a manual switch", async () => {
  const app = frontend();
  app.navigate("#B");
  app.respond(app.capabilities, { model: { kind: "mock" }, tools: [], engine: {}, execution: {} });
  await settle();
  assert.equal(app.requests.length, 1);
  app.respond(app.requests.shift(), session("B"));
  await settle();
  assert.equal(app.state.sessionId, "B");
});

test("a failed automatic replacement can be retried without racing another missing-session response", async () => {
  const app = frontend();
  await app.create("A");
  const source = app.state.source;
  const submission = app.submit();
  const turn = app.requests.shift();
  source.onerror();
  app.respond(app.requests.shift(), missing, 404);
  app.respond(turn, missing, 404);
  await settle();
  assert.equal(app.requests.length, 1);
  const create = app.requests.shift();
  assert.equal(create.init.method, "POST");
  app.respond(create, {}, 201);
  await settle();
  await submission;
  assert.equal(app.ui.retrySession.hidden, false);
  assert.equal(app.state.source, source);
  assert.equal(source.closed, false);
  assert.equal(app.location.hash, "#A");
  click(app.ui.retrySession);
  const retry = app.requests.shift();
  assert.equal(retry.init.method, "POST");
  app.respond(retry, session("B"), 201);
  await settle();
  assert.equal(app.location.hash, "#B");
  assert.equal(source.closed, true);
});

test("a missing-session response before hashchange cannot preempt the new hash", async () => {
  const app = frontend();
  await app.create("A");
  app.state.source.onerror();
  app.location.hash = "#B";
  app.respond(app.requests.shift(), missing, 404);
  await settle();
  assert.equal(app.requests.length, 0);
  app.navigate("#B");
  const lookup = app.requests.shift();
  assert.equal(lookup.url, "/v1/sessions/B");
  app.respond(lookup, session("B"));
  await settle();
  assert.equal(app.state.sessionId, "B");
});
