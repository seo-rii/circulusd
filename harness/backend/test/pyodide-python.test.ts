import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { existsSync, lstatSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import fs from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";

import { PyodideExecutor } from "../src/pyodide/executor.ts";
import { PYTHON_OUTPUT_LIMIT, createPythonTool, sessionWorkspace } from "../src/python-tool.ts";
import { executeTool, type ToolContext, type ToolExecution } from "../src/tools.ts";

// One executor (one interpreter per session) for most of this file: loading
// Pyodide takes a second or two per process.
let executor: PyodideExecutor;
const sessions = new Set<string>();

before(async () => {
  executor = await PyodideExecutor.start({ workspaceLimitBytes: 4 * 1024 * 1024 });
});

after(async () => {
  for (const sessionId of sessions) await executor.closeSession(sessionId);
  await executor.close();
});

/** The warm session most tests share; a test that needs its own interpreter or workspace calls newSession(). */
let shared: string | undefined;
function sharedSession(): string {
  shared ??= newSession();
  return shared;
}

function newSession(): string {
  const sessionId = `pyodide_${randomUUID().replaceAll("-", "_")}`;
  sessions.add(sessionId);
  return sessionId;
}

function context(sessionId: string, signal = new AbortController().signal): ToolContext {
  return {
    sessionId,
    turnId: "turn_pyodide",
    toolCallId: "call_pyodide",
    signal,
    effect: { requestDigest: `sha256:${"cd".repeat(32)}`, replayPolicy: "never", operation: "external-tool.call" },
  };
}

function run(sessionId: string, code: string, options: { stdin?: string; timeoutMs?: number; signal?: AbortSignal } = {}): Promise<ToolExecution> {
  return executor.run({
    code,
    stdin: options.stdin ?? "",
    timeoutMs: options.timeoutMs ?? 30_000,
    context: context(sessionId, options.signal),
  });
}

/** Runs through the tool definition (source repair, budgets, rendering). */
function tool(sessionId: string, code: string, stdin?: string): Promise<ToolExecution> {
  return executeTool([createPythonTool(executor)], "python", stdin === undefined ? { code } : { code, stdin }, context(sessionId));
}

test("pyodide runs a script and returns stdout and stderr", async () => {
  const session = sharedSession();
  assert.deepEqual(await run(session, "print('hello', 6 * 7)"), { text: "hello 42", isError: false });
  assert.deepEqual(await run(session, "import sys\nprint('out')\nprint('err', file=sys.stderr)"), {
    text: "out\n--- stderr ---\nerr",
    isError: false,
  });
  assert.deepEqual(await run(session, "x = 1"), { text: "(no output)", isError: false });
  const version = await run(session, "import sys; print(sys.version_info[:2] >= (3, 12), sys.platform)");
  assert.deepEqual(version, { text: "True emscripten", isError: false });
});

test("pyodide reports exit codes like the python executable", async () => {
  const session = sharedSession();
  assert.deepEqual(await run(session, "import sys; sys.exit(0)"), { text: "(no output)", isError: false });
  assert.deepEqual(await run(session, "raise SystemExit"), { text: "(no output)", isError: false });
  const three = await run(session, "import sys\nprint('partial')\nsys.exit(3)");
  assert.equal(three.isError, true);
  assert.equal(three.text, "exit code 3\n--- stdout ---\npartial\n--- stderr ---\n(empty)");
  const message = await run(session, "import sys; sys.exit('bye')");
  assert.equal(message.text, "exit code 1\n--- stdout ---\n(empty)\n--- stderr ---\nbye");
  assert.match((await run(session, "import sys; sys.exit(256 + 7)")).text, /^exit code 7\n/);
});

test("pyodide prints the traceback of an uncaught exception without its own frames", async () => {
  const session = sharedSession();
  const result = await run(session, "def explode():\n    raise ValueError('boom')\n\nexplode()\n");
  assert.equal(result.isError, true);
  assert.equal(
    result.text,
    [
      "exit code 1",
      "--- stdout ---",
      "(empty)",
      "--- stderr ---",
      "Traceback (most recent call last):",
      '  File "script.py", line 4, in <module>',
      "    explode()",
      "    ~~~~~~~^^",
      '  File "script.py", line 2, in explode',
      "    raise ValueError('boom')",
      "ValueError: boom",
    ].join("\n"),
  );
  const syntax = await run(session, "print(1");
  assert.equal(syntax.isError, true);
  assert.match(syntax.text, /^exit code 1\n[\s\S]*--- stderr ---\n {2}File "script\.py", line 1\n {4}print\(1\n[\s\S]*SyntaxError: '\(' was never closed$/);
  assert.doesNotMatch(syntax.text, /Traceback|<exec>|_pyodide/);
});

test("pyodide feeds stdin to each call separately", async () => {
  const session = sharedSession();
  const first = await run(session, "import sys\nprint(input().upper())\nprint(sys.stdin.read().split())", { stdin: "first line\nrest of it\n" });
  assert.deepEqual(first, { text: "FIRST LINE\n['rest', 'of', 'it']", isError: false });
  // The previous call left nothing behind in the interpreter's stdin buffer.
  assert.deepEqual(await run(session, "print(input())", { stdin: "second\nunread" }), { text: "second", isError: false });
  assert.deepEqual(await run(session, "import sys; print(repr(sys.stdin.read()))"), { text: "''", isError: false });
});

test("each pyodide call starts a fresh __main__ while files persist in /workspace", async () => {
  const session = sharedSession();
  assert.deepEqual(
    await run(session, "import os\nx = 41\nopen('state.txt', 'w').write('kept')\nopen('helper.py', 'w').write('VALUE = 1\\n')\nprint(os.getcwd())"),
    { text: "/workspace", isError: false },
  );
  const fresh = await run(session, "print(x)");
  assert.match(fresh.text, /NameError: name 'x' is not defined/);
  assert.deepEqual(await run(session, "import helper\nprint(open('state.txt').read(), helper.VALUE)"), { text: "kept 1", isError: false });
  // A module the previous call imported is loaded again from the edited file.
  assert.deepEqual(await run(session, "open('helper.py', 'w').write('VALUE = 2\\n')\nimport helper\nprint(helper.VALUE)"), {
    text: "2",
    isError: false,
  });
  assert.equal(existsSync(join(sessionWorkspace(session), "state.txt")), true);
});

test("pyodide workspaces are per session and removed with the session", async () => {
  const first = newSession();
  const second = newSession();
  await run(first, "open('mine.txt', 'w').write('first')");
  const other = await run(second, "import os\nprint(os.listdir('.'))\nopen('mine.txt')");
  assert.equal(other.isError, true);
  assert.match(other.text, /--- stdout ---\n\[\]\n/);
  assert.match(other.text, /FileNotFoundError/);
  const workspace = sessionWorkspace(first);
  assert.equal(existsSync(join(workspace, "mine.txt")), true);
  await executor.closeSession(first);
  sessions.delete(first);
  assert.equal(existsSync(workspace), false);
});

test("a pyodide call that runs past its timeout is killed and the next call starts a new interpreter", async () => {
  const session = newSession();
  await run(session, "open('before.txt', 'w').write('saved')");
  const launches = executor.describe().launches as number;
  const started = Date.now();
  const result = await run(session, "import sys\nprint('looping', flush=True)\nwhile True:\n    pass", { timeoutMs: 1_500 });
  assert.ok(Date.now() - started < 10_000);
  assert.equal(result.isError, true);
  assert.match(result.text, /^timed out after 1500 ms; the process was killed\n--- stdout ---\nlooping\n/);
  assert.deepEqual(await run(session, "print(open('before.txt').read())"), { text: "saved", isError: false });
  assert.equal(executor.describe().launches, launches + 1);
});

test("a pyodide call times out even when an earlier call left the interpreter busy", async () => {
  const session = newSession();
  const leftover = await run(session, "import asyncio\nasyncio.get_event_loop().call_later(0.1, lambda: exec('while True: pass'))\nprint('scheduled')");
  assert.deepEqual(leftover, { text: "scheduled", isError: false });
  await new Promise((resolve) => setTimeout(resolve, 300));
  const blocked = await run(session, "print('never runs')", { timeoutMs: 1_500 });
  assert.match(blocked.text, /^timed out after 1500 ms; the process was killed\n/);
  assert.deepEqual(await run(session, "print('fresh')"), { text: "fresh", isError: false });
});

test("pyodide stops an interpreter that a leftover background task keeps busy between calls", async () => {
  const watched = new PyodideExecutor({ heartbeatTimeoutMs: 1_500 });
  const sessionId = `watched_${randomUUID()}`;
  try {
    const call = (code: string) => watched.run({ code, stdin: "", timeoutMs: 30_000, context: context(sessionId) });
    assert.deepEqual(await call("import asyncio\nasyncio.get_event_loop().call_later(0.1, lambda: exec('while True: pass'))\nprint('left')"), {
      text: "left",
      isError: false,
    });
    assert.equal(watched.liveSessions as number, 1);
    const deadline = Date.now() + 10_000;
    while (watched.liveSessions !== 0 && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(watched.liveSessions, 0);
    assert.deepEqual(await call("print('back')"), { text: "back", isError: false });
  } finally {
    await watched.closeSession(sessionId);
    await watched.close();
  }
});

test("aborting a pyodide call kills it and the session keeps working", async () => {
  const session = newSession();
  await run(session, "print('warm')");
  const controller = new AbortController();
  const pending = run(session, "while True:\n    pass", { signal: controller.signal });
  setTimeout(() => controller.abort(), 300);
  const result = await pending;
  assert.equal(result.isError, true);
  assert.match(result.text, /^the process was cancelled\n/);
  assert.deepEqual(await run(session, "print('again')"), { text: "again", isError: false });
});

test("pyodide output is cut at the tool's limit with the usual note", async () => {
  const session = sharedSession();
  const result = await run(session, `print('x' * ${PYTHON_OUTPUT_LIMIT * 8})\nprint('é' * ${PYTHON_OUTPUT_LIMIT * 2}, file=__import__('sys').stderr)`);
  assert.equal(result.isError, false);
  const [stdout, stderr] = result.text.split("\n--- stderr ---\n") as [string, string];
  assert.equal(stdout, `${"x".repeat(PYTHON_OUTPUT_LIMIT)}\n[truncated at ${PYTHON_OUTPUT_LIMIT} characters]`);
  assert.equal(stderr, `${"é".repeat(PYTHON_OUTPUT_LIMIT)}\n[truncated at ${PYTHON_OUTPUT_LIMIT} characters]`);
});

test("the python tool on pyodide repairs one-line code and describes the runtime's limits", async () => {
  const session = sharedSession();
  const repaired = await tool(session, String.raw`for i in range(2):\n    print(i)`);
  assert.deepEqual(repaired, {
    text: 'note: the code arrived on a single line with literal "\\n" escapes; they were converted to real newlines before running.\n0\n1',
    isError: false,
  });
  const failing = await tool(session, String.raw`x = 1\nraise RuntimeError("line two")`);
  assert.match(failing.text, /File "script\.py", line 2, in <module>\n {4}raise RuntimeError\("line two"\)/);
  assert.deepEqual(await tool(session, "print(input())", "piped"), { text: "piped", isError: false });
  const description = createPythonTool(executor).description;
  for (const phrase of ["Pyodide", "subprocess", "threads", "no network", "micropip", "/workspace"]) {
    assert.ok(description.includes(phrase), `description mentions ${phrase}`);
  }
});

test("pyodide runs asyncio programs and refuses threads", async () => {
  const session = sharedSession();
  assert.deepEqual(await run(session, "import asyncio\nasync def main():\n    await asyncio.sleep(0.01)\n    return 5\nprint(asyncio.run(main()))"), {
    text: "5",
    isError: false,
  });
  assert.match((await run(session, "import threading\nthreading.Thread(target=print).start()")).text, /RuntimeError: can't start new thread/);
});

test("pyodide reports itself truthfully in describe()", () => {
  const details = executor.describe();
  assert.equal(details.mode, "pyodide");
  assert.match(String(details.pyodide), /^\d+\.\d+\.\d+$/);
  assert.match(String(details.python), /^3\.\d+\.\d+$/);
  assert.match(String(details.network), /^NOT isolated/);
  assert.match(String(details.isolation), /permission model/);
});

// ------------------------------------------------------------------ isolation

test("isolation: python cannot read or write host files outside its workspace", async () => {
  const outside = mkdtempSync(join(tmpdir(), "pyodide-outside-"));
  try {
    writeFileSync(join(outside, "secret.txt"), "host secret");
    const victim = newSession();
    await run(victim, "open('private.txt', 'w').write('other session')");
    const session = sharedSession();
    const script = [
      "import os, pyodide_js",
      "def attempt(label, action):",
      "    try:",
      "        print(label, 'ALLOWED', action())",
      "    except Exception as error:",
      "        print(label, 'denied', type(error).__name__)",
      `attempt('mount-outside', lambda: (pyodide_js.mountNodeFS('/outside', ${JSON.stringify(outside)}), os.listdir('/outside')))`,
      `attempt('mount-other-session', lambda: (pyodide_js.mountNodeFS('/victim', ${JSON.stringify(sessionWorkspace(victim))}), os.listdir('/victim')))`,
      `attempt('mount-workspace-root', lambda: (pyodide_js.mountNodeFS('/root-of-all', ${JSON.stringify(join(sessionWorkspace(session), ".."))}), os.listdir('/root-of-all')))`,
      `attempt('symlink-out', lambda: (os.symlink(${JSON.stringify(join(outside, "secret.txt"))}, 'link'), open('link').read()))`,
      "attempt('dotdot', lambda: open('/workspace/../etc/passwd').read())",
    ].join("\n");
    const result = await run(session, script);
    assert.equal(result.isError, false, result.text);
    for (const label of ["mount-outside", "mount-other-session", "mount-workspace-root", "symlink-out", "dotdot"]) {
      assert.match(result.text, new RegExp(`^${label} denied `, "m"), result.text);
    }
    assert.doesNotMatch(result.text, /host secret|other session|ALLOWED/);
    // No symlink pointing out of the workspace was left on the host.
    for (const entry of readdirSync(sessionWorkspace(session))) {
      assert.equal(lstatSync(join(sessionWorkspace(session), entry)).isSymbolicLink(), false, entry);
    }
    const write = await run(session, [
      "import pyodide_js",
      "try:",
      `    pyodide_js.mountNodeFS('/outside-w', ${JSON.stringify(outside)})`,
      "    open('/outside-w/planted.txt', 'w').write('x')",
      "    print('ALLOWED')",
      "except Exception as error:",
      "    print('denied', type(error).__name__)",
    ].join("\n"));
    assert.match(write.text, /^denied /);
    assert.equal(existsSync(join(outside, "planted.txt")), false);
  } finally {
    rmSync(outside, { recursive: true, force: true });
  }
});

test("isolation: python cannot start processes and the interpreter survives the attempts", async () => {
  const session = sharedSession();
  const script = [
    "import os, subprocess",
    "def attempt(label, action):",
    "    try:",
    "        print(label, 'ALLOWED', action())",
    "    except Exception as error:",
    "        print(label, 'denied', type(error).__name__)",
    "attempt('subprocess', lambda: subprocess.run(['id']))",
    "attempt('os.system', lambda: os.system('id'))",
    "attempt('os.popen', lambda: os.popen('id').read())",
    "attempt('fork', lambda: os.fork())",
  ].join("\n");
  const result = await run(session, script);
  assert.equal(result.isError, false, result.text);
  for (const label of ["subprocess", "os.system", "os.popen", "fork"]) {
    assert.match(result.text, new RegExp(`^${label} denied `, "m"), result.text);
  }
  assert.deepEqual(await run(session, "print('still here')"), { text: "still here", isError: false });
  // The C-level system() under os.system asks Node for a shell. The child's
  // module hook and the permission model both refuse it; Pyodide treats that
  // as fatal, so the interpreter is replaced and nothing ran.
  const marker = join(sessionWorkspace(session), "spawned");
  const direct = await run(session, `import posix\nposix.system(${JSON.stringify(`touch ${marker}`)})`);
  assert.equal(direct.isError, true);
  assert.match(direct.text, /the Python runtime failed: /);
  assert.equal(existsSync(marker), false);
  assert.deepEqual(await run(session, "print('replaced')"), { text: "replaced", isError: false });
});

test("isolation: Python's js module and the FFI expose none of the child's JavaScript globals", async () => {
  const session = sharedSession();
  const script = [
    "import js, pyodide_js",
    "print(list(js.object_keys()))",
    "for name in ('process', 'require', 'globalThis', 'fetch', 'Function', 'eval', 'WebSocket', 'XMLHttpRequest'):",
    "    print(name, hasattr(js, name))",
    "try:",
    "    pyodide_js.loadPackage.constructor('return process')()",
    "    print('Function constructor ALLOWED')",
    "except Exception as error:",
    "    print('Function constructor denied', type(error).__name__, 'EvalError' in str(error))",
    "try:",
    "    from pyodide.code import run_js",
    "    run_js('process')",
    "    print('run_js ALLOWED')",
    "except Exception as error:",
    "    print('run_js denied', type(error).__name__)",
  ].join("\n");
  const result = await run(session, script);
  assert.equal(result.isError, false, result.text);
  const lines = result.text.split("\n");
  assert.equal(lines[0], "[]");
  for (const name of ["process", "require", "globalThis", "fetch", "Function", "eval", "WebSocket", "XMLHttpRequest"]) {
    assert.ok(lines.includes(`${name} False`), `${name} is not visible: ${result.text}`);
  }
  assert.ok(lines.includes("Function constructor denied JsException True"), result.text);
  assert.match(result.text, /^run_js denied /m);
});

test("isolation: Pyodide's own network routes do not reach a listening port", async () => {
  const connections: string[] = [];
  const server: Server = createServer((socket) => {
    connections.push(String(socket.remotePort));
    socket.destroy();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  try {
    const session = sharedSession();
    // Pyodide's Node socket layer loads node:net on request; the next call would then have working sockets.
    const init = await run(session, [
      "import asyncio, pyodide_js",
      "async def main():",
      "    try:",
      "        await pyodide_js._api.initializeNodeSockFS()",
      "        print('sockfs ALLOWED')",
      "    except Exception as error:",
      "        print('sockfs denied', type(error).__name__)",
      "asyncio.run(main())",
    ].join("\n"));
    assert.match(init.text, /^sockfs denied /, init.text);
    const script = [
      "import asyncio, socket, pyodide_js",
      "def attempt(label, action):",
      "    try:",
      "        print(label, 'ALLOWED', action())",
      "    except Exception as error:",
      "        print(label, 'denied', type(error).__name__)",
      `attempt('socket', lambda: socket.create_connection(('127.0.0.1', ${port}), timeout=2))`,
      `attempt('open_url', lambda: __import__('pyodide.http').http.open_url('http://127.0.0.1:${port}/'))`,
      "async def via_asyncio():",
      `    reader, writer = await asyncio.wait_for(asyncio.open_connection('127.0.0.1', ${port}), 2)`,
      "    return 'connected'",
      "attempt('asyncio', lambda: asyncio.run(via_asyncio()))",
      "async def via_pyfetch():",
      "    from pyodide.http import pyfetch",
      `    return await pyfetch('http://127.0.0.1:${port}/')`,
      "attempt('pyfetch', lambda: asyncio.run(via_pyfetch()))",
      "async def via_load_package():",
      `    return await pyodide_js.loadPackage('http://127.0.0.1:${port}/evil-1.0-py3-none-any.whl')`,
      "attempt('loadPackage', lambda: asyncio.run(via_load_package()))",
    ].join("\n");
    const result = await run(session, script);
    assert.equal(result.isError, false, result.text);
    for (const label of ["socket", "open_url", "asyncio", "pyfetch"]) {
      assert.match(result.text, new RegExp(`^${label} denied `, "m"), result.text);
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.deepEqual(connections, [], "no connection reached the listener");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("isolation: the interpreter's memory and the workspace's size are capped", async () => {
  const session = sharedSession();
  const memory = await run(session, [
    "chunks = []",
    "try:",
    "    while True:",
    "        chunks.append(bytearray(32 * 1024 * 1024))",
    "except MemoryError:",
    "    print('MemoryError after', len(chunks) * 32, 'MiB')",
  ].join("\n"));
  assert.match(memory.text, /^MemoryError after \d+ MiB$/, memory.text);
  assert.ok(Number(/after (\d+)/.exec(memory.text)?.[1]) < 512);
  const disk = await run(session, "open('big.bin', 'wb').write(b'x' * (5 * 1024 * 1024))");
  assert.equal(disk.isError, true);
  assert.match(disk.text, /OSError: \[Errno \d+\] No space left on device/);
  assert.deepEqual(await run(session, "open('small.bin', 'wb').write(b'x' * 1024); print('fits')"), { text: "fits", isError: false });
});

// --------------------------------------------------------- session limits

test("closing an executor before the queue starts never launches an interpreter", async () => {
  const local = new PyodideExecutor();
  const session = newSession();
  const pending = local.run({ code: "print('late')", stdin: "", timeoutMs: 30_000, context: context(session) });
  await local.close();
  assert.match((await pending).text, /^the process was cancelled/);
  assert.equal(local.describe().launches, 0);
  assert.equal(local.liveSessions, 0);
  assert.equal(existsSync(sessionWorkspace(session)), false);
});

test("closing a session during startup drains its queue before removing the workspace", async () => {
  const local = new PyodideExecutor();
  const session = newSession();
  const request = { code: "print('late')", stdin: "", timeoutMs: 30_000, context: context(session) };
  try {
    const first = local.run(request);
    const queued = local.run(request);
    await Promise.resolve(); // Admit the first call and let it wait for child.ready().
    assert.equal(local.liveSessions, 1);
    const closing = local.closeSession(session);
    await assert.rejects(local.run(request), /session is closing/);
    await closing;
    for (const result of await Promise.all([first, queued])) assert.match(result.text, /^the process was cancelled/);
    assert.equal(local.describe().launches, 1);
    assert.equal(local.liveSessions, 0);
    assert.equal(existsSync(sessionWorkspace(session)), false);
  } finally {
    await local.close();
  }
});

test("overlapping executor and session closes drain a loading interpreter before removing its workspace", async () => {
  const local = new PyodideExecutor();
  const session = newSession();
  const workspace = sessionWorkspace(session);
  const request = { code: "print('late')", stdin: "", timeoutMs: 30_000, context: context(session) };
  const first = local.run(request);
  const queued = local.run(request);
  const drained = queued.then(() => existsSync(workspace));
  await Promise.resolve(); // The first call has launched and is waiting for child.ready().
  assert.equal(local.liveSessions, 1);
  const closing = local.close();
  const repeated = local.close();
  const cleanup = local.closeSession(session);
  const duplicate = local.closeSession(session);
  await Promise.all([closing, repeated, cleanup, duplicate]);
  assert.equal(repeated, closing);
  assert.equal(duplicate, cleanup);
  assert.equal(await drained, true, "the workspace must outlive the last queued call");
  assert.equal(existsSync(workspace), false);
  for (const result of await Promise.all([first, queued])) assert.match(result.text, /^the process was cancelled/);
  await assert.rejects(local.run(request), /executor is closed/);
});

test("executor close waits for other calls even when an earlier cleanup fails", async (t) => {
  const local = new PyodideExecutor();
  const session = newSession();
  const broken = newSession();
  let drained = false;
  const remove = fs.rm;
  t.mock.method(fs, "rm", async (...args: Parameters<typeof remove>) => {
    if (args[0] === sessionWorkspace(broken)) throw new Error("cleanup failed");
    if (args[0] === sessionWorkspace(session)) assert.equal(drained, true, "cleanup must wait for its own call");
    await remove(...args);
  });
  syncBuiltinESMExports();
  try {
    const loading = local.run({ code: "print('late')", stdin: "", timeoutMs: 30_000, context: context(session) })
      .then(() => { drained = true; });
    await Promise.resolve();
    const failed = assert.rejects(local.closeSession(broken), /cleanup failed/);
    const closing = assert.rejects(local.close(), /cleanup failed/).then(() => {
      assert.equal(drained, true, "shutdown must wait for other calls before reporting the failure");
    });
    await Promise.all([failed, closing, loading, local.closeSession(session)]);
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
    await local.closeSession(session);
  }
});

test("an interpreter loading for a call is busy when a second session arrives", async () => {
  const local = new PyodideExecutor({ maxSessions: 1 });
  const first = newSession();
  const second = newSession();
  const call = (session: string) =>
    local.run({ code: "print('ready')", stdin: "", timeoutMs: 30_000, context: context(session) });
  try {
    const [result] = await Promise.all([call(first), assert.rejects(call(second), /interpreters are busy/)]);
    assert.deepEqual(result, { text: "ready", isError: false });
    assert.equal(local.describe().launches, 1);
  } finally {
    await local.closeSession(first);
    await local.closeSession(second);
    await local.close();
  }
});

test("pyodide stops idle interpreters and keeps at most maxSessions warm", async () => {
  const limited = new PyodideExecutor({ maxSessions: 1, sessionIdleMs: 400, heartbeatTimeoutMs: 60_000 });
  const first = `limited_${randomUUID()}`;
  const second = `limited_${randomUUID()}`;
  try {
    const call = (sessionId: string, code: string) =>
      limited.run({ code, stdin: "", timeoutMs: 30_000, context: context(sessionId) });
    assert.deepEqual(await call(first, "open('a.txt', 'w').write('A'); print('one')"), { text: "one", isError: false });
    assert.equal(limited.liveSessions, 1);
    assert.deepEqual(await call(second, "print('two')"), { text: "two", isError: false });
    // The first session's interpreter made room; its files stay.
    assert.equal(limited.liveSessions, 1);
    assert.deepEqual(await call(first, "print(open('a.txt').read())"), { text: "A", isError: false });
    assert.equal(limited.describe().launches, 3);
    await new Promise((resolve) => setTimeout(resolve, 1_000));
    assert.equal(limited.liveSessions, 0);
    assert.deepEqual(await call(first, "print(open('a.txt').read())"), { text: "A", isError: false });
  } finally {
    await limited.closeSession(first);
    await limited.closeSession(second);
    await limited.close();
  }
});
