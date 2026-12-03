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
