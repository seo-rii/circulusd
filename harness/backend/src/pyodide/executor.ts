/**
 * Runs the `python` tool on Pyodide (CPython compiled to WebAssembly) from the
 * `pyodide` npm package, offline. Each session gets its own Node child process
 * (child.ts) started under Node's permission model, kept warm between calls,
 * killed on timeout or abort and started again on the next call. The session's
 * workspace is a host directory mounted at /workspace.
 *
 * The child process is the boundary, not Pyodide: Python can reach the
 * JavaScript of the process it runs in through Pyodide's FFI. What the
 * permission model enforces (file system, processes, workers, addons) holds;
 * the network is not covered by Node 24's permission model, so the child only
 * removes the network routes Pyodide offers (best effort).
 */
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { mkdirSync, realpathSync } from "node:fs";
import { rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { fileURLToPath } from "node:url";

import {
  PYTHON_OUTPUT_LIMIT,
  formatOutcome,
  pythonWorkspaceRoot,
  sessionWorkspace,
  truncateText,
  type PythonExecutor,
  type PythonRunRequest,
} from "../python-tool.ts";
import type { ToolExecution } from "../tools.ts";

export interface PyodideExecutorOptions {
  /** Directory of the `pyodide` npm package; default: the one this package depends on. */
  readonly pyodideDirectory?: string;
  /** Warm interpreters kept at once; the least recently used idle one is stopped beyond that. Default 16. */
  readonly maxSessions?: number;
  /** Stop a session's interpreter after this idle time; 0 = never. Default 1 h. */
  readonly sessionIdleMs?: number;
  /** How long an interpreter may take to load. Default 60 s. */
  readonly startupTimeoutMs?: number;
  /** Stop an interpreter that sends no heartbeat for this long between calls. Default 10 s. */
  readonly heartbeatTimeoutMs?: number;
  /** WebAssembly memory per interpreter. Default 512 MiB. */
  readonly memoryLimitBytes?: number;
  /** Bytes of files a session's workspace may grow to through writes. Default 256 MiB. */
  readonly workspaceLimitBytes?: number;
  readonly log?: (line: string) => void;
}

export const PYODIDE_DEFAULT_MAX_SESSIONS = 16;
export const PYODIDE_DEFAULT_SESSION_IDLE_MS = 60 * 60_000;
export const PYODIDE_DEFAULT_STARTUP_TIMEOUT_MS = 60_000;
export const PYODIDE_DEFAULT_HEARTBEAT_TIMEOUT_MS = 10_000;
export const PYODIDE_DEFAULT_MEMORY_LIMIT_BYTES = 512 * 1024 * 1024;
export const PYODIDE_DEFAULT_WORKSPACE_LIMIT_BYTES = 256 * 1024 * 1024;
/** Bytes per stream the child forwards: enough for PYTHON_OUTPUT_LIMIT UTF-16 units of any UTF-8 text. */
const OUTPUT_LIMIT_BYTES = 4 * PYTHON_OUTPUT_LIMIT;
/** A protocol line longer than this means the child misbehaves. */
const MAX_LINE_LENGTH = 1024 * 1024;
const CHILD_STDERR_LIMIT = 8 * 1024;
const WASM_PAGE_BYTES = 64 * 1024;

const CHILD_SCRIPT = realpathSync(fileURLToPath(new URL("./child.ts", import.meta.url)));

export function defaultPyodideDirectory(): string {
  return realpathSync(dirname(createRequire(import.meta.url).resolve("pyodide/package.json")));
}

export interface PyodideReady {
  readonly pyodide: string;
  readonly python: string;
  readonly loadMs: number;
}

type ChildMessage =
  | ({ readonly type: "ready" } & PyodideReady)
  | { readonly type: "output"; readonly id: number; readonly stream: "stdout" | "stderr"; readonly data: string }
  | { readonly type: "done"; readonly id: number; readonly exitCode: number }
  | { readonly type: "fatal"; readonly id: number | null; readonly message: string }
  | { readonly type: "heartbeat" };

interface RunCapture {
  readonly id: number;
  readonly stdout: Capture;
  readonly stderr: Capture;
  readonly settle: (result: { exitCode: number } | { fatal: string } | { exited: string }) => void;
}

class Capture {
  readonly #decoder = new StringDecoder("utf8");
  #text = "";
  #truncated = false;

  push(chunk: Buffer): void {
    if (this.#truncated) return;
    this.#text += this.#decoder.write(chunk);
    if (this.#text.length > PYTHON_OUTPUT_LIMIT) {
      this.#text = truncateText(this.#text, PYTHON_OUTPUT_LIMIT);
      this.#truncated = true;
    }
  }

  /** Truncated also when the child stopped forwarding at its byte limit. */
  finish(): { text: string; truncated: boolean } {
    if (!this.#truncated) this.#text += this.#decoder.end();
    return { text: this.#text, truncated: this.#truncated || this.#bytes >= OUTPUT_LIMIT_BYTES };
  }

  #bytes = 0;
  count(length: number): void {
    this.#bytes += length;
  }
}

/** One session's interpreter process. */
class PyodideChild {
  readonly #process: ChildProcessWithoutNullStreams;
  readonly #ready: Promise<PyodideReady>;
  #stderr = "";
  #run: RunCapture | null = null;
  #nextId = 1;
  #exit: string | undefined;
  #dying = false;
  #loaded = false;
  #lastHeard = Date.now();
  readonly exited: Promise<string>;

  constructor(
    workspace: string,
    pyodideDirectory: string,
    options: {
      readonly memoryLimitBytes: number;
      readonly workspaceLimitBytes: number;
      readonly startupTimeoutMs: number;
      readonly heartbeatTimeoutMs: number;
      readonly log: (line: string) => void;
    },
  ) {
    const config = JSON.stringify({
      pyodideDirectory,
      workspace,
      outputLimitBytes: OUTPUT_LIMIT_BYTES,
      workspaceLimitBytes: options.workspaceLimitBytes,
    });
    this.#process = spawn(
      process.execPath,
      [
        "--permission",
        `--allow-fs-read=${pyodideDirectory}`,
        `--allow-fs-read=${CHILD_SCRIPT}`,
        `--allow-fs-read=${workspace}`,
        `--allow-fs-write=${workspace}`,
        // No eval / new Function: Python could otherwise build arbitrary
        // JavaScript from any function proxy's constructor.
        "--disallow-code-generation-from-strings",
        // Pyodide needs WebAssembly stack switching (JSPI). It is on by default
        // only from Node 24.x releases after 24.1.0, so ask for it explicitly.
        "--experimental-wasm-jspi",
        `--wasm-max-mem-pages=${Math.max(1, Math.floor(options.memoryLimitBytes / WASM_PAGE_BYTES))}`,
        "--no-warnings",
        CHILD_SCRIPT,
        config,
      ],
      {
        cwd: workspace,
        // Nothing from the backend's environment (NODE_OPTIONS could widen the permissions).
        env: process.platform === "win32" && process.env.SYSTEMROOT !== undefined ? { SYSTEMROOT: process.env.SYSTEMROOT } : {},
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      },
    );
    this.exited = new Promise((resolve) => {
      // "close", not "exit": a fatal message written just before exiting must be read first.
      this.#process.once("close", (code, signal) => {
        this.#exit = signal === null ? `status ${code ?? "unknown"}` : signal;
        resolve(this.#exit);
      });
      this.#process.once("error", (error) => {
        this.#exit = `spawn error: ${error.message}`;
        resolve(this.#exit);
      });
    });
    this.#process.stdin.on("error", () => {});
    this.#process.stderr.setEncoding("utf8");
    this.#process.stderr.on("data", (chunk: string) => this.#appendStderr(chunk));

    let resolveReady!: (ready: PyodideReady) => void;
    let rejectReady!: (error: Error) => void;
    this.#ready = new Promise((resolve, reject) => {
      resolveReady = resolve;
      rejectReady = reject;
    });
    // Avoid an unhandled rejection when nobody waits (a child stopped while idle).
    this.#ready.catch(() => undefined);
    const startup = setTimeout(() => {
      rejectReady(new Error(`pyodide did not load within ${options.startupTimeoutMs} ms`));
      this.kill();
    }, options.startupTimeoutMs);

    let pending = "";
    this.#process.stdout.setEncoding("utf8");
    this.#process.stdout.on("data", (chunk: string) => {
      pending += chunk;
      let newline = pending.indexOf("\n");
      while (newline !== -1) {
        const line = pending.slice(0, newline);
        pending = pending.slice(newline + 1);
        let message: ChildMessage | undefined;
        try {
          message = JSON.parse(line) as ChildMessage;
        } catch {
          this.#appendStderr(`unexpected output: ${line.slice(0, 200)}\n`);
        }
        if (message !== undefined && message !== null && typeof message === "object") {
          this.#handle(message, resolveReady, rejectReady, startup);
        }
        newline = pending.indexOf("\n");
      }
      if (pending.length > MAX_LINE_LENGTH) {
        this.#appendStderr("protocol line too long\n");
        pending = "";
        this.kill();
      }
    });
    const watchdog = setInterval(() => {
      if (!this.#loaded || this.#dying || this.#run !== null || Date.now() - this.#lastHeard <= options.heartbeatTimeoutMs) return;
      options.log(`[pyodide] interpreter in ${workspace} stopped answering between calls (a leftover background task?); stopping it`);
      this.kill();
    }, Math.max(100, Math.min(1_000, options.heartbeatTimeoutMs / 4)));
    watchdog.unref();
    void this.exited.then((status) => {
      clearInterval(watchdog);
      clearTimeout(startup);
      rejectReady(new Error(`pyodide process exited (${status}) while loading${this.#diagnostics()}`));
      this.#run?.settle({ exited: status });
      this.#run = null;
    });
  }

  #appendStderr(text: string): void {
    if (this.#stderr.length < CHILD_STDERR_LIMIT) this.#stderr = (this.#stderr + text).slice(0, CHILD_STDERR_LIMIT);
  }

  #diagnostics(): string {
    const text = this.#stderr.trim();
    return text === "" ? "" : `: ${text.slice(-2000)}`;
  }

  #handle(
    message: ChildMessage,
    resolveReady: (ready: PyodideReady) => void,
    rejectReady: (error: Error) => void,
    startup: NodeJS.Timeout,
  ): void {
    this.#lastHeard = Date.now();
    switch (message.type) {
      case "heartbeat":
        return;
      case "ready":
        this.#loaded = true;
        clearTimeout(startup);
        resolveReady({ pyodide: String(message.pyodide), python: String(message.python), loadMs: Number(message.loadMs) });
        return;
      case "fatal":
        // The child exits right after this; no further call may be sent to it.
        this.#dying = true;
        clearTimeout(startup);
        rejectReady(new Error(`pyodide failed: ${String(message.message)}`));
        if (this.#run !== null && (message.id === null || message.id === this.#run.id)) {
          this.#run.settle({ fatal: String(message.message) });
          this.#run = null;
        }
        return;
      default:
        break;
    }
    const run = this.#run;
    if (run === null || message.id !== run.id) return;
    if (message.type === "output" && typeof message.data === "string") {
      const capture = message.stream === "stderr" ? run.stderr : run.stdout;
      const chunk = Buffer.from(message.data, "base64");
      capture.count(chunk.length);
      capture.push(chunk);
    } else if (message.type === "done" && typeof message.exitCode === "number") {
      this.#run = null;
      this.#lastHeard = Date.now();
      run.settle({ exitCode: message.exitCode });
    }
  }

  ready(): Promise<PyodideReady> {
    return this.#ready;
  }

  get alive(): boolean {
    return this.#exit === undefined && !this.#dying;
  }

  kill(): void {
    this.#dying = true;
    if (this.#exit !== undefined) return;
    this.#process.kill("SIGKILL");
  }

  /** Runs one script; the caller enforces the time limit by killing the process. */
  run(
    code: string,
    stdin: string,
  ): Promise<{ stdout: Capture; stderr: Capture; result: { exitCode: number } | { fatal: string } | { exited: string } }> {
    if (this.#run !== null) throw new Error("pyodide child is busy");
    const id = this.#nextId++;
    return new Promise((resolve) => {
      const stdout = new Capture();
      const stderr = new Capture();
      this.#run = {
        id,
        stdout,
        stderr,
        settle: (result) => resolve({ stdout, stderr, result }),
      };
      if (this.#exit !== undefined) {
        this.#run = null;
        resolve({ stdout, stderr, result: { exited: this.#exit } });
        return;
      }
      this.#process.stdin.write(`${JSON.stringify({ type: "run", id, code, stdin })}\n`);
    });
  }

  diagnostics(): string {
    return this.#diagnostics();
  }
}

interface SessionState {
  child: PyodideChild | null;
  lastUsed: number;
  /** Includes queued calls and the time spent waiting for the child to load. */
  pending: number;
  /** Serializes the session's calls: one script at a time per interpreter. */
  queue: Promise<unknown>;
  idleTimer: NodeJS.Timeout | undefined;
}

export class PyodideExecutor implements PythonExecutor {
  readonly kind = "pyodide" as const;
  readonly #pyodideDirectory: string;
  readonly #maxSessions: number;
  readonly #sessionIdleMs: number;
  readonly #startupTimeoutMs: number;
  readonly #heartbeatTimeoutMs: number;
  readonly #memoryLimitBytes: number;
  readonly #workspaceLimitBytes: number;
  readonly #log: (line: string) => void;
  readonly #sessions = new Map<string, SessionState>();
  readonly #closing = new Map<string, Promise<void>>();
  #ready: PyodideReady | null = null;
  #probeMs = 0;
  #launches = 0;
  #shutdown: Promise<void> | null = null;

  constructor(options: PyodideExecutorOptions = {}) {
    this.#pyodideDirectory = realpathSync(options.pyodideDirectory ?? defaultPyodideDirectory());
    this.#maxSessions = options.maxSessions ?? PYODIDE_DEFAULT_MAX_SESSIONS;
    this.#sessionIdleMs = options.sessionIdleMs ?? PYODIDE_DEFAULT_SESSION_IDLE_MS;
    this.#startupTimeoutMs = options.startupTimeoutMs ?? PYODIDE_DEFAULT_STARTUP_TIMEOUT_MS;
    this.#heartbeatTimeoutMs = options.heartbeatTimeoutMs ?? PYODIDE_DEFAULT_HEARTBEAT_TIMEOUT_MS;
    this.#memoryLimitBytes = options.memoryLimitBytes ?? PYODIDE_DEFAULT_MEMORY_LIMIT_BYTES;
    this.#workspaceLimitBytes = options.workspaceLimitBytes ?? PYODIDE_DEFAULT_WORKSPACE_LIMIT_BYTES;
    this.#log = options.log ?? (() => {});
  }

  /** Creates the executor and proves it with a throwaway interpreter running `print('ok')`. */
  static async start(options: PyodideExecutorOptions = {}): Promise<PyodideExecutor> {
    const executor = new PyodideExecutor(options);
    const started = Date.now();
    const probeSession = `probe-${process.pid}-${Date.now()}`;
    try {
      const result = await executor.run({
        code: "print('ok')",
        stdin: "",
        timeoutMs: executor.#startupTimeoutMs,
        context: {
          sessionId: probeSession,
          turnId: "probe",
          toolCallId: "probe",
          signal: new AbortController().signal,
          effect: { requestDigest: "probe", replayPolicy: "never", operation: "probe" },
        },
      });
      if (result.isError || result.text !== "ok") throw new Error(`probe run failed: ${result.text}`);
      executor.#probeMs = Date.now() - started;
    } finally {
      await executor.closeSession(probeSession);
    }
    return executor;
  }

  get ready(): (PyodideReady & { readonly probeMs: number }) | null {
    return this.#ready === null ? null : { ...this.#ready, probeMs: this.#probeMs };
  }

  get liveSessions(): number {
    let live = 0;
    for (const session of this.#sessions.values()) if (session.child?.alive === true) live += 1;
    return live;
  }

  describe(): Record<string, unknown> {
    return {
      mode: "pyodide",
      runtime: "Pyodide (CPython compiled to WebAssembly) from the pyodide npm package, loaded offline",
      pyodide: this.#ready?.pyodide ?? null,
      python: this.#ready?.python ?? null,
      node: process.version,
      isolation:
        "one Node child process per session under the Node permission model: file reads limited to the pyodide package and " +
        "the session's workspace, writes to the workspace; no child processes, workers, native addons or WASI; " +
        "string code generation disabled; Python's js module is an empty object",
      network:
        "NOT isolated: Node 24's permission model does not restrict the network; the child removes the network routes " +
        "Pyodide offers (best effort). Use CIRCULUSD_TEST_SANDBOX=circulusd for an isolating sandbox",
      scope: "one interpreter process per session, kept warm; killed on timeout/abort/idle and started again on the next call",
      sessions: { max: this.#maxSessions, idleMs: this.#sessionIdleMs, live: this.liveSessions },
      limits: { memoryBytes: this.#memoryLimitBytes, workspaceBytes: this.#workspaceLimitBytes },
      launches: this.#launches,
      workspaces: pythonWorkspaceRoot(),
      package: this.#pyodideDirectory,
    };
  }

  #session(sessionId: string): SessionState {
    let session = this.#sessions.get(sessionId);
    if (session === undefined) {
      session = { child: null, lastUsed: Date.now(), pending: 0, queue: Promise.resolve(), idleTimer: undefined };
      this.#sessions.set(sessionId, session);
    }
    return session;
  }

  run(request: PythonRunRequest): Promise<ToolExecution> {
    if (this.#shutdown !== null) return Promise.reject(new Error("pyodide executor is closed"));
    if (this.#closing.has(request.context.sessionId)) return Promise.reject(new Error("pyodide session is closing"));
    const session = this.#session(request.context.sessionId);
    session.pending += 1;
    const result = session.queue.then(() => this.#runNow(session, request)).finally(() => {
      session.pending -= 1;
    });
    session.queue = result.catch(() => undefined);
    return result;
  }

  async #runNow(session: SessionState, request: PythonRunRequest): Promise<ToolExecution> {
    const { context } = request;
    const timeoutMs = Math.max(1, Math.trunc(request.timeoutMs));
    const cancelled = (): ToolExecution =>
      formatOutcome({
        stdout: "", stderr: "", stdoutTruncated: false, stderrTruncated: false,
        exitCode: -1, timedOut: false, cancelled: true, outputLimitExceeded: false,
        signal: null, timeoutMs, scriptPath: null,
      });
    // The queue may outlive its session. Never launch a new child or submit
    // a script after closure, even if the same session ID is reused.
    const stopped = () => context.signal.aborted || this.#shutdown !== null || this.#sessions.get(context.sessionId) !== session;
    if (stopped()) return cancelled();
    clearTimeout(session.idleTimer);
    session.lastUsed = Date.now();
    let child = session.child;
    if (child === null || !child.alive) {
      child = this.#launch(context.sessionId);
      session.child = child;
    }
    // Loading is not part of the script's time limit, but an abort stops it.
    const onAbortDuringLoad = (): void => child.kill();
    context.signal.addEventListener("abort", onAbortDuringLoad, { once: true });
    try {
      const ready = await child.ready();
      this.#ready ??= ready;
    } catch (error) {
      if (stopped()) return cancelled();
      throw error;
    } finally {
      context.signal.removeEventListener("abort", onAbortDuringLoad);
    }
    if (stopped()) return cancelled();

    let timedOut = false;
    let aborted = false;
    const onAbort = (): void => {
      aborted = true;
      child.kill();
    };
    context.signal.addEventListener("abort", onAbort, { once: true });
    // The clock starts when the request is sent, not when the child says it
    // started: work a previous script left behind (an asyncio callback that
    // never returns) can keep the child from ever reading the request.
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, timeoutMs);
    let outcome;
    try {
      outcome = await child.run(request.code, request.stdin);
    } finally {
      clearTimeout(timer);
      context.signal.removeEventListener("abort", onAbort);
      session.lastUsed = Date.now();
      if (session.child === child) this.#armIdle(context.sessionId, session);
    }
    const stdout = outcome.stdout.finish();
    const stderr = outcome.stderr.finish();
    const { result } = outcome;
    if (!("exitCode" in result) && session.child === child) {
      // Killed, or the interpreter failed: the next call starts a new process.
      child.kill();
      session.child = null;
    }
    if ("exitCode" in result) {
      return formatOutcome({
        stdout: stdout.text, stderr: stderr.text, stdoutTruncated: stdout.truncated, stderrTruncated: stderr.truncated,
        exitCode: result.exitCode, timedOut: false, cancelled: false, outputLimitExceeded: false,
        signal: null, timeoutMs, scriptPath: null,
      });
    }
    if (timedOut || aborted || stopped()) {
      return formatOutcome({
        stdout: stdout.text, stderr: stderr.text, stdoutTruncated: stdout.truncated, stderrTruncated: stderr.truncated,
        exitCode: -1, timedOut, cancelled: !timedOut, outputLimitExceeded: false,
        signal: null, timeoutMs, scriptPath: null,
      });
    }
    // The interpreter itself failed (a fatal Pyodide error, the process died).
    const reason = "fatal" in result ? `the Python runtime failed: ${result.fatal}` : `the Python runtime process exited (${result.exited})`;
    this.#log(`[pyodide] session ${context.sessionId}: ${reason}${child.diagnostics()}`);
    const note = `${reason.slice(0, 2000)}\n(the interpreter is started again on the next call; files in /workspace are kept)`;
    return formatOutcome({
      stdout: stdout.text,
      stderr: stderr.text === "" ? note : `${stderr.text}\n${note}`,
      stdoutTruncated: stdout.truncated,
      stderrTruncated: false,
      exitCode: -1, timedOut: false, cancelled: false, outputLimitExceeded: false,
      signal: null, timeoutMs, scriptPath: null,
    });
  }

  #launch(sessionId: string): PyodideChild {
    this.#evictBeyondLimit(sessionId);
    const workspace = sessionWorkspace(sessionId);
    mkdirSync(workspace, { recursive: true });
    const child = new PyodideChild(realpathSync(workspace), this.#pyodideDirectory, {
      memoryLimitBytes: this.#memoryLimitBytes,
      workspaceLimitBytes: this.#workspaceLimitBytes,
      startupTimeoutMs: this.#startupTimeoutMs,
      heartbeatTimeoutMs: this.#heartbeatTimeoutMs,
      log: this.#log,
    });
    this.#launches += 1;
    return child;
  }

  /** Makes room for one more interpreter: stops the least recently used idle one. */
  #evictBeyondLimit(sessionId: string): void {
    const live = [...this.#sessions.entries()].filter(
      ([id, session]) => id !== sessionId && session.child !== null && session.child.alive,
    );
    if (live.length < this.#maxSessions) return;
    const idle = live.filter(([, session]) => session.pending === 0).sort((a, b) => a[1].lastUsed - b[1].lastUsed);
    const victim = idle[0];
    if (victim === undefined) {
      throw new Error(`all ${this.#maxSessions} python interpreters are busy; try again when a call has finished`);
    }
    this.#log(`[pyodide] stopping session ${victim[0]}'s interpreter (more than ${this.#maxSessions} sessions)`);
    this.#stopChild(victim[1]);
  }

  #armIdle(sessionId: string, session: SessionState): void {
    clearTimeout(session.idleTimer);
    if (this.#sessionIdleMs === 0) return;
    session.idleTimer = setTimeout(() => {
      if (session.pending > 0) return;
      this.#log(`[pyodide] stopping session ${sessionId}'s idle interpreter`);
      this.#stopChild(session);
    }, this.#sessionIdleMs);
    session.idleTimer.unref();
  }

  #stopChild(session: SessionState): void {
    clearTimeout(session.idleTimer);
    session.child?.kill();
    session.child = null;
  }

  #drainSession(session: SessionState): Promise<unknown> {
    const child = session.child;
    this.#stopChild(session);
    // Keep the child's exit on the queue so a concurrent closeSession()
    // still waits for it after the executor has detached the child.
    if (child !== null) session.queue = Promise.all([session.queue, child.exited]);
    return session.queue;
  }

  closeSession(sessionId: string): Promise<void> {
    const closing = this.#closing.get(sessionId);
    if (closing !== undefined) return closing;
    const session = this.#sessions.get(sessionId);
    this.#sessions.delete(sessionId);
    const drained = session === undefined ? Promise.resolve() : this.#drainSession(session);
    const cleanup = drained
      .then(() => rm(sessionWorkspace(sessionId), { recursive: true, force: true }))
      .finally(() => this.#closing.delete(sessionId));
    this.#closing.set(sessionId, cleanup);
    return cleanup;
  }

  close(): Promise<void> {
    if (this.#shutdown !== null) return this.#shutdown;
    const pending: Promise<unknown>[] = [...this.#closing.values()];
    for (const session of this.#sessions.values()) pending.push(this.#drainSession(session));
    // Keep sessions discoverable by closeSession() until every queue has
    // settled, even if a workspace removal already failed.
    this.#shutdown = Promise.allSettled(pending).then((results) => {
      this.#sessions.clear();
      const failure = results.find((result) => result.status === "rejected");
      if (failure) throw failure.reason;
    });
    return this.#shutdown;
  }
}

