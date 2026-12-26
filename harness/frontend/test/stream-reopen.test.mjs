import assert from "node:assert/strict";
import test from "node:test";
import { frontend } from "./support/frontend.mjs";

const CLOSED = 2;
const settle = () => new Promise((resolve) => setImmediate(resolve));

async function failStream(app, status) {
  const source = app.state.source;
  source.readyState = CLOSED;
  source.onerror();
  const probe = app.requests.shift();
  assert.equal(probe.url, `/v1/sessions/${app.state.sessionId}`);
  if (status === null) probe.reject(new TypeError("fetch failed"));
  else app.respond(probe, status === 200 ? { sessionId: app.state.sessionId } : { error: { message: "bad gateway" } }, status);
  await settle();
  return source;
}

for (const status of [502, 503, 200, null]) {
  test(`a stream the browser closed is reopened after the last event when the session probe ${status === null ? "fails" : `answers ${status}`}`, async () => {
    const app = frontend();
    app.select("A");
    assert.equal(app.streams[0].url, "/v1/sessions/A/events");
    app.state.source.emit({ id: null, type: "stream.open", data: {} });
    app.state.source.emit({ id: 7, type: "model.started", turnId: "turn_A", data: {} }, "7");

    const first = await failStream(app, status);
    assert.equal(app.streams.length, 1, "the reopen waits for its delay");
    assert.deepEqual(app.timers.map((timer) => timer.delay), [1_000]);
    app.timers.shift().run();
    assert.equal(app.streams.length, 2);
    assert.equal(first.closed, true);
    assert.equal(app.streams[1].url, "/v1/sessions/A/events?lastEventId=7");
    assert.equal(app.state.source, app.streams[1]);

    // The reopened stream fails before it opens: the wait grows.
    await failStream(app, status);
    assert.deepEqual(app.timers.map((timer) => timer.delay), [2_000]);
  });
}

test("a stream the browser is still retrying is left alone", async () => {
  const app = frontend();
  app.select("A");
  const source = app.state.source;
  source.readyState = 0;
  source.onerror();
  app.respond(app.requests.shift(), { sessionId: "A" });
  await settle();
  assert.equal(app.timers.length, 0);
  assert.equal(app.streams.length, 1);
  assert.equal(source.closed, false);
});

test("a pending reopen does not replace the stream of a newer session", async () => {
  const app = frontend();
  app.select("A");
  await failStream(app, 502);
  await app.create("B");
  const current = app.state.source;
  app.timers.shift().run();
  assert.equal(app.state.source, current);
  assert.equal(app.streams.at(-1).url, "/v1/sessions/B/events");
});

test("a hung session probe cannot strand a closed stream", async () => {
  const app = frontend();
  app.select("A");
  const source = app.state.source;
  source.readyState = CLOSED;
  source.onerror();
  source.onerror();
  assert.equal(app.requests.length, 1);
  const probe = app.requests.shift();
  const { signal } = probe.init;
  signal.addEventListener("abort", () => probe.reject(signal.reason));
  assert.deepEqual(app.timers.map(({ delay }) => delay), [30_000]);
  app.timers.shift().run();
  await settle();
  assert.equal(signal.aborted, true);
  assert.deepEqual(app.timers.map(({ delay }) => delay), [1_000]);
  app.timers.shift().run();
  assert.equal(source.closed, true);
  assert.equal(app.streams.length, 2);
});

test("replayed event IDs and a prior terminal event cannot unlock a newly accepted turn", async () => {
  const app = frontend();
  await app.create("A");
  const accepted = { type: "turn.accepted", id: 1, turnId: "old", data: { prompt: "old" } };
  app.state.source.emit(accepted);
  app.state.source.emit({ type: "turn.completed", id: 2, turnId: "old", data: {} });
  const submission = app.submit("next");
  app.respond(app.requests.shift(), { turnId: "new" }, 202);
  await submission;
  app.state.source.emit(accepted);
  app.state.source.emit({ type: "turn.completed", id: 2, turnId: "old", data: {} });
  assert.equal(app.state.eventCount, 2);
  app.state.source.emit({ type: "turn.failed", id: 3, turnId: "other", data: {} });
  assert.equal(app.state.activeTurnId, "new");
  assert.equal(app.ui.send.disabled, true);
  assert.equal(app.ui.abort.disabled, false);
});

test("the session snapshot owns Abort throughout historical replay", async () => {
  const app = frontend();
  app.location.hash = "#saved";
  const navigation = app.resumeOrCreate();
  app.respond(app.requests.shift(), {
    sessionId: "saved", runtimeRevisionDigest: "sha256:r", lastEventId: 3, activeTurnId: "live",
  });
  await navigation;
  assert.equal(app.ui.send.disabled, true);
  assert.equal(app.ui.abort.disabled, false);
  app.state.source.emit({ type: "turn.accepted", id: 1, turnId: "old", data: { prompt: "old" } });
  assert.equal(app.state.activeTurnId, "live");
  app.state.source.emit({ type: "turn.completed", id: 2, turnId: "old", data: {} });
  assert.equal(app.state.activeTurnId, "live");
  app.state.source.emit({ type: "turn.accepted", id: 3, turnId: "live", data: { prompt: "next" } });
  app.state.source.emit({ type: "turn.completed", id: 4, turnId: "live", data: {} });
  assert.equal(app.ui.send.disabled, false);
  assert.equal(app.ui.abort.disabled, true);
});
