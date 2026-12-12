import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createServer, type ServerResponse } from "node:http";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("../scripts/smoke-turn.mjs", import.meta.url));

function event(type: string, turnId = "current"): string {
  return `data: ${JSON.stringify({ type, turnId, data: {} })}\n\n`;
}

async function runSmoke(events: (response: ServerResponse) => void) {
  const server = createServer((request, response) => {
    request.resume();
    if (request.url === "/v1/sessions/s/events") {
      response.setHeader("content-type", "text/event-stream; charset=utf-8");
      events(response);
      return;
    }
    response.setHeader("content-type", "application/json");
    switch (request.url) {
      case "/v1/capabilities": response.end(JSON.stringify({ model: { kind: "mock", modelId: "test" } })); break;
      case "/v1/sessions": response.end(JSON.stringify({ sessionId: "s" })); break;
      case "/v1/sessions/s/turns": response.end(JSON.stringify({ turnId: "current" })); break;
      default: response.writeHead(404).end();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const child = spawn(process.execPath, [script, `http://127.0.0.1:${address.port}`, "hello"], {
      timeout: 30_000,
      env: { ...process.env, SMOKE_TIMEOUT_MS: "15000" },
    });
    let output = "";
    for (const stream of [child.stdout, child.stderr]) stream.on("data", (chunk) => { output += chunk; });
    const [code, signal] = await once(child, "close");
    assert.equal(signal, null, output);
    return { code, output };
  } finally {
    server.close();
    server.closeAllConnections();
  }
}

test("smoke-turn only succeeds for the requested turn, without waiting for SSE to close", async () => {
  const { code, output } = await runSmoke((response) => {
    response.write(event("turn.failed", "prior"));
    response.write(event("turn.completed").replaceAll("\n", "\r\n"));
  });
  assert.equal(code, 0, output);
  assert.match(output, /turn.completed/);
});

for (const type of ["turn.failed", "turn.aborted"]) {
  test(`smoke-turn exits with an error on ${type}`, async () => {
    const { code, output } = await runSmoke((response) => response.end(event(type)));
    assert.equal(code, 1, output);
    assert.ok(output.includes(type), output);
  });
}

test("smoke-turn fails if the stream closes after replaying another turn", async () => {
  const { code, output } = await runSmoke((response) => response.end(event("turn.completed", "prior")));
  assert.equal(code, 1, output);
  assert.match(output, /closed.*current/);
});

test("smoke-turn rejects an HTTP error even if the body looks like a completion", async () => {
  const { code, output } = await runSmoke((response) => response.writeHead(503).end(event("turn.completed")));
  assert.equal(code, 1, output);
  assert.match(output, /503/);
});

test("smoke-turn rejects a non-SSE response", async () => {
  const { code, output } = await runSmoke((response) => {
    response.setHeader("content-type", "text/plain");
    response.end(event("turn.completed"));
  });
  assert.equal(code, 1, output);
  assert.match(output, /text\/event-stream/);
});
