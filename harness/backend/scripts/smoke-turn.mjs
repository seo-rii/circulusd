// Drive one session through the running backend and print the durable event
// stream compactly. Useful for checking a real model end to end.
//   node scripts/smoke-turn.mjs [base-url] [prompt...]
const base = process.argv[2] ?? "http://127.0.0.1:8090";
const prompts = process.argv.length > 3 ? process.argv.slice(3) : ["12*(3+4) 계산해줘"];
const timeoutMs = Number(process.env.SMOKE_TIMEOUT_MS ?? "180000");

async function request(path, options = {}) {
  const response = await fetch(base + path, { signal: AbortSignal.timeout(timeoutMs), ...options });
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error(`${path} returned HTTP ${response.status}`);
  }
  return response;
}

const capabilities = await (await request("/v1/capabilities")).json();
console.log(`model: ${capabilities.model.kind} ${capabilities.model.modelId} @ ${capabilities.model.baseUrl ?? "-"}`);
const session = await (await request("/v1/sessions", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: "{}",
})).json();
if (typeof session.sessionId !== "string" || !session.sessionId) throw new Error("Missing session ID");
console.log(`session: ${session.sessionId}`);

for (const prompt of prompts) {
  const accepted = await (await request(`/v1/sessions/${session.sessionId}/turns`, {
    method: "POST",
    headers: { "content-type": "application/json", "idempotency-key": crypto.randomUUID() },
    body: JSON.stringify({ messages: [{ role: "user", content: prompt }] }),
  })).json();
  if (typeof accepted.turnId !== "string" || !accepted.turnId) throw new Error("Missing turn ID");
  console.log(`\n> ${prompt}   (${accepted.turnId})`);
  await watchTurn(accepted.turnId);
}

async function watchTurn(turnId) {
  const started = Date.now();
  const response = await request(`/v1/sessions/${session.sessionId}/events`);
  const mediaType = response.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
  if (mediaType !== "text/event-stream" || !response.body) {
    await response.body?.cancel();
    throw new Error(`Expected a text/event-stream body for ${turnId}`);
  }
  const decoder = new TextDecoder();
  let buffer = "";
  let thinking = 0;
  let deltas = 0;
  // Leaving the async iterator also cancels the still-open SSE response.
  for await (const value of response.body) {
    buffer += decoder.decode(value, { stream: true });
    const blocks = buffer.split(/\r?\n\r?\n/);
    buffer = blocks.pop();
    for (const block of blocks) {
      const data = block.split(/\r?\n/).filter((line) => line.startsWith("data:")).map((line) => line.slice(5));
      if (data.length === 0) continue;
      const event = JSON.parse(data.join("\n"));
      if (event.turnId !== turnId) continue;
      const d = event.data ?? {};
      const elapsed = `${((Date.now() - started) / 1000).toFixed(1)}s`;
      switch (event.type) {
        case "model.thinking": thinking += d.text.length; break;
        case "model.delta": deltas += 1; break;
        case "model.started": console.log(`  [${elapsed}] model.started  history=${d.historyInjected} ctxMsgs=${d.contextMessages}`); break;
        case "model.settled":
          console.log(`  [${elapsed}] model.settled  stop=${d.stopReason ?? d.outcome} thinking=${thinking}ch deltas=${deltas}` +
            (d.toolCalls?.length ? ` tools=${d.toolCalls.map((c) => `${c.name}(${JSON.stringify(c.arguments)})`).join(",")}` : "") +
            (d.error ? ` error=${d.error.message}` : ""));
          thinking = 0; deltas = 0;
          break;
        case "tool.completed": console.log(`  [${elapsed}] tool.completed ${d.name} -> ${JSON.stringify(d.text)}${d.isError ? " (error)" : ""}`); break;
        case "turn.completed":
          console.log(`  [${elapsed}] turn.completed steps=${d.steps} checkpoint#${d.checkpoint?.sequence}`);
          console.log(`  answer: ${JSON.stringify(d.message?.text)}`);
          return;
        case "turn.failed":
        case "turn.aborted":
          throw new Error(`${event.type} for ${turnId}: ${JSON.stringify(d.error)}`);
        default: break;
      }
    }
  }
  throw new Error(`Event stream closed before turn.completed for ${turnId}`);
}
