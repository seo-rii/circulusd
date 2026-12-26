import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { runInNewContext } from "node:vm";

class Element {
  children = [];
  listeners = new Map();
  disabled = false;
  value = "";
  title = "";
  #text = "";
  classList = { add() {}, remove() {} };
  append(...children) { this.children.push(...children); }
  set textContent(value) { this.#text = String(value); this.children = []; }
  get textContent() { return this.#text + this.children.map((child) => child.textContent).join(""); }
  set innerHTML(value) { this.textContent = value; }
  addEventListener(type, listener) { this.listeners.set(type, listener); }
}

export function frontend() {
  const elements = new Map();
  const requests = [];
  const streams = [];
  const timers = [];
  const location = { hash: "" };
  const listeners = new Map();
  const capabilities = Promise.withResolvers();
  class EventSource {
    listeners = new Map();
    closed = false;
    readyState = 0;
    onerror = null;
    constructor(url) { this.url = url; streams.push(this); }
    addEventListener(type, listener) { this.listeners.set(type, listener); }
    close() { this.closed = true; }
    emit(event, lastEventId = "") {
      this.listeners.get(event.type)?.({ data: JSON.stringify(event), lastEventId });
    }
  }
  const context = {
    document: {
      getElementById(id) {
        if (!elements.has(id)) elements.set(id, new Element());
        return elements.get(id);
      },
      createElement: () => new Element(),
      createTextNode(text) { const element = new Element(); element.textContent = text; return element; },
    },
    window: { addEventListener(type, handler) { listeners.set(type, handler); } },
    history: { replaceState(_state, _title, hash) { location.hash = hash; } },
    location, EventSource, console, AbortController,
    crypto: { randomUUID },
    requestAnimationFrame() {},
    // Timers are collected, not run: a test runs the ones it expects.
    setTimeout(run, delay) {
      const timer = { run, delay };
      timers.push(timer);
      return timer;
    },
    clearTimeout(timer) {
      const index = timers.indexOf(timer);
      if (index !== -1) timers.splice(index, 1);
    },
    fetch(url, init) {
      // Keep startup suspended so each test selects its own initial session.
      if (url === "/v1/capabilities") {
        init.signal.addEventListener("abort", () => capabilities.reject(init.signal.reason));
        return capabilities.promise;
      }
      return new Promise((resolve, reject) => requests.push({ url, init, resolve, reject }));
    },
  };
  const source = readFileSync(new URL("../../app.js", import.meta.url), "utf8");
  runInNewContext(source + "\nwindow.testApp = { state, ui, newSession, submitPrompt, abortTurn, resumeOrCreate, openEvents, handleEvent, describePython };", context);
  // The startup fetch stays suspended in tests that drive the session directly.
  const capabilitiesTimer = timers.shift();
  const app = context.window.testApp;
  function respond(request, body, status = 200) {
    request.resolve(new Response(status === 204 ? null : JSON.stringify(body), { status }));
  }
  function select(sessionId) {
    app.state.sessionId = sessionId;
    app.openEvents(sessionId);
  }
  async function create(sessionId) {
    const promise = app.newSession();
    respond(requests.shift(), { sessionId, runtimeRevisionDigest: "sha256:revision" });
    await promise;
  }
  function submit(prompt = "hello") {
    app.ui.prompt.value = prompt;
    return app.submitPrompt();
  }
  function navigate(hash) {
    location.hash = hash;
    listeners.get("hashchange")();
  }
  return { ...app, requests, streams, timers, location, capabilities, capabilitiesTimer, navigate, respond, select, create, submit };
}
