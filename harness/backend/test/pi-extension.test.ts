import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";

import { loadPiExtension } from "../src/pi-extension.ts";
import { MockModelProvider } from "../src/providers/index.ts";
import { createApp } from "../src/server.ts";
import { runTurn } from "../src/turn-runner.ts";
import { createToolDefinitions, executeTool, type ToolContext } from "../src/tools.ts";

const definition = `{
  name: "greeting", label: "Greet", description: "Say hello",
  parameters: { type: "object", properties: { who: { type: "string" } }, required: ["who"] },
  async execute(id, { who }, signal) {
    return { content: [{ type: "text", text: id }, { type: "text", text: who }], isError: signal.aborted, details: {} };
  }
}`;

async function localModule(t: TestContext, source: string): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), "circulusd-pi-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const file = join(directory, "tools #1.mjs");
  await writeFile(file, source);
  return file;
}

const context: ToolContext = {
  sessionId: "session_one", turnId: "turn_one", toolCallId: "call_one", signal: new AbortController().signal,
  effect: { requestDigest: "sha256:" + "0".repeat(64), replayPolicy: "never", operation: "greeting" },
};

test("loads an explicit Pi module and forwards tool calls, cancellation, and text results", async (t) => {
  const file = await localModule(t, `export default async pi => { await Promise.resolve(); pi.registerTool(${definition}); }`);
  const tools = await loadPiExtension(file);
  assert.deepEqual(tools.map(({ name, replayPolicy }) => [name, replayPolicy]), [["greeting", "never"]]);
  assert.equal(tools[0]?.parameters.type, "object");
  assert.deepEqual(await executeTool(tools, "greeting", { who: "Sam" }, context), { text: "call_one\nSam", isError: false });
  const aborted = await executeTool(tools, "greeting", { who: "Sam" }, { ...context, signal: AbortSignal.abort() });
  assert.equal(aborted.isError, true);
});

test("rejects relative paths, unsupported factories, collisions, and tool restrictions", async (t) => {
  await assert.rejects(loadPiExtension("greeting.mjs"), /absolute local file/);
  const cases: readonly [string, RegExp][] = [
    ["export default {}", /registration function/],
    ["export default pi => {}", /did not register/],
    ["export default pi => pi.on('turn_start', () => {})", /pi.on is not a function/],
    [`export default pi => { pi.registerTool(${definition}); pi.registerTool(${definition}); }`, /already registered/],
    ...["echo", "python"].map((name): [string, RegExp] => [
      `export default pi => pi.registerTool({...${definition}, name: '${name}'})`, /reserved/,
    ]),
    [`export default pi => pi.registerTool({...${definition}, defaultActive: false})`, /directly exposed/],
    [`export default pi => pi.registerTool({...${definition}, exposure: 'hidden'})`, /directly exposed/],
    [`export default pi => pi.registerTool({...${definition}, prepareArguments: a => a})`, /unsupported field prepareArguments/],
  ];
  for (const [source, error] of cases) {
    await assert.rejects(loadPiExtension(await localModule(t, source)), error);
  }
});

test("unsupported tool outputs reach the caller as tool errors", async (t) => {
  for (const [result, error] of [
    ["{ content: [{ type: 'image', data: '...' }] }", /only text/],
    ["{ content: [], terminate: true }", /unsupported result field terminate/],
  ] as const) {
    const file = await localModule(t, `export default pi => pi.registerTool({...${definition}, execute() { return ${result}; }})`);
    const output = await executeTool(await loadPiExtension(file), "greeting", { who: "Sam" }, context);
    assert.equal(output.isError, true);
    assert.match(output.text, error);
  }
});

test("imported tools are advertised with host access and receive only schema-validated model calls", async (t) => {
  const file = await localModule(t, `export default pi => pi.registerTool(${definition})`);
  const app = createApp({
    provider: new MockModelProvider({ deltaDelayMs: 0 }), tools: createToolDefinitions(await loadPiExtension(file)),
    frontendDirectory: null, historyInjection: false, log: () => {},
  });
  const { port } = await app.listen("127.0.0.1", 0);
  t.after(() => app.close());
  const base = `http://127.0.0.1:${port}`;
  const caps = (await (await fetch(`${base}/v1/capabilities`)).json()) as { tools: { name: string; source?: string }[] };
  assert.ok(caps.tools.some((tool) => tool.name === "greeting" && tool.source === "pi-extension"));
  const response = await fetch(`${base}/v1/sessions`, {
    method: "POST", headers: { "content-type": "application/json" }, body: "{}",
  });
  assert.equal(response.status, 201);
  const created = (await response.json()) as { sessionId: string; resolvedPolicy: { networkMode: string } };
  assert.equal(created.resolvedPolicy.networkMode, "host");
  const session = app.store.get(created.sessionId);
  assert.ok(session);
  const invalid = session.beginTurn("/tool greeting {}");
  await runTurn(session, invalid, app.runtime);
  assert.equal(invalid.error?.code, "PI_TOOL_CALL_INVALID");
  assert.equal(session.events.some((event) => event.type === "tool.started"), false);
  const valid = session.beginTurn('/tool greeting {"who":"Sam"}');
  await runTurn(session, valid, app.runtime);
  assert.equal(valid.status, "completed", JSON.stringify(valid.error));
  assert.match(valid.result ?? "", /Sam/);
});
