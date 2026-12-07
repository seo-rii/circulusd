/**
 * One session's Pyodide interpreter. PyodideExecutor (executor.ts) starts this
 * file as its own Node process under the permission model; it must not import
 * anything but Node built-ins and the pyodide package, because the process may
 * read only that package, this file and the session's workspace.
 *
 * Protocol: newline-delimited JSON. The parent writes
 *   {"type":"run","id":n,"code":"…","stdin":"…"}
 * to stdin, one at a time. This process writes to stdout
 *   {"type":"ready","pyodide":"…","python":"…","loadMs":n}   once, after loading
 *   {"type":"output","id":n,"stream":"stdout"|"stderr","data":"<base64>"}
 *   {"type":"done","id":n,"exitCode":n}                          when it ends
 *   {"type":"heartbeat"}                                          every second between runs
 *   {"type":"fatal","id":n|null,"message":"…"}                   then exits
 * Nothing else may write to stdout, so console output goes to stderr.
 */
import { constants as fsConstants, fstatSync, lstatSync, readdirSync, type Stats } from "node:fs";
import { registerHooks } from "node:module";
import { join, sep } from "node:path";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";

interface ChildConfig {
  readonly pyodideDirectory: string;
  readonly workspace: string;
  /** Bytes forwarded per stream and run; the parent truncates by characters. */
  readonly outputLimitBytes: number;
  /** Total bytes of regular files in the workspace that writes may reach. */
  readonly workspaceLimitBytes: number;
}

const config = JSON.parse(process.argv[2] ?? "{}") as ChildConfig;

function send(message: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

for (const method of ["log", "info", "debug", "warn"] as const) {
  console[method] = (...args: unknown[]) => console.error(...args);
}

// ---------------------------------------------------------------- hardening
//
// The permission model (set by the parent) confines the file system and
// forbids child processes, workers, native addons and WASI; it does not cover
// the network. Python reaches JavaScript through Pyodide's FFI, so the
// following removes the network routes Pyodide itself offers. This is
// best effort, not a boundary: see the README.

// Only the modules Pyodide loads itself. This hook also covers the `require`
// that pyodide.asm.mjs builds with createRequire, so `ws` (Emscripten's
// socket layer), node:net/node:tls (Pyodide's Node socket layer),
// node:child_process, workers, and scripts from the workspace or data: URLs
// cannot be loaded.
const ALLOWED_BUILTINS = new Set(["node:fs", "node:fs/promises", "node:path", "node:url", "node:vm", "node:crypto", "node:module", "node:tty"]);
const pyodidePrefix = pathToFileURL(config.pyodideDirectory + sep).href;
registerHooks({
  resolve(specifier, context, nextResolve) {
    const builtin = specifier.startsWith("node:") ? specifier : `node:${specifier}`;
    if (ALLOWED_BUILTINS.has(builtin)) return { url: builtin, shortCircuit: true };
    let url: string | undefined;
    try {
      url = nextResolve(specifier, context).url;
    } catch {
      url = undefined;
    }
    if (url !== undefined && url.startsWith(pyodidePrefix)) return { url, shortCircuit: true };
    throw new Error(`module ${JSON.stringify(specifier)} is not available in the pyodide runtime`);
  },
});

// Pyodide would use these for package downloads and its HTTP helpers.
for (const name of ["fetch", "WebSocket", "EventSource", "XMLHttpRequest"]) {
  Reflect.deleteProperty(globalThis, name);
}
// Loads any built-in (node:net included) past the hook above.
Reflect.deleteProperty(process, "getBuiltinModule");
// Emscripten's NODEFS reads the open(2) flags from process.binding, which the
// permission model forbids; hand it the same numbers from the public API.
Object.defineProperty(process, "binding", {
  configurable: true,
  writable: true,
  value: (name: string) => {
    if (name === "constants") return { fs: fsConstants };
    throw new Error(`process.binding(${JSON.stringify(name)}) is not available`);
  },
});

// ------------------------------------------------------------------- loading

interface ErrnoErrorConstructor {
  new (errno: number): Error;
}

interface NodeFsStream {
  readonly nfd: number;
  position: number;
}

type StreamWrite = (stream: NodeFsStream, buffer: Uint8Array, offset: number, length: number, position: number) => number;

interface PyodideApi {
  readonly version: string;
  readonly FS: {
    mkdirTree(path: string): void;
    readonly ErrnoError: ErrnoErrorConstructor;
    readonly filesystems: { readonly NODEFS: { readonly stream_ops: { write: StreamWrite } } };
  };
  mountNodeFS(emscriptenPath: string, hostPath: string): void;
  runPython(code: string): unknown;
  setStdin(options: { read(buffer: Uint8Array): number; isatty?: boolean }): void;
  setStdout(options: { write(buffer: Uint8Array): number; isatty?: boolean }): void;
  setStderr(options: { write(buffer: Uint8Array): number; isatty?: boolean }): void;
}

interface Runner {
  /** Runs with stack switching, so asyncio.run and other blocking-on-a-promise code works. */
  callPromising(source: string): Promise<number>;
}

const ENOSPC = 51; // Emscripten's errno numbering

const BOOTSTRAP = String.raw`
def __circulusd_setup():
    import atexit, builtins, errno, importlib, io, linecache, os, sys, traceback, types

    def no_processes(*args, **kwargs):
        raise OSError(errno.ENOSYS, "this Python runs on Pyodide (WebAssembly) and cannot start processes")

    # Emscripten's system() would ask Node for a shell, which the permission
    # model refuses with an error Pyodide treats as fatal.
    os.system = no_processes
    os.chdir("/workspace")
    base_modules = set(sys.modules)
    base_path = [entry for entry in sys.path if entry not in ("", ".")]
    base_environ = dict(os.environ)
    base_main = sys.modules["__main__"]
    filename = "script.py"

    def exit_status(exc):
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code & 0xFF
        try:
            print(code, file=sys.stderr)
        except BaseException:
            pass
        return 1

    def report(kind, value, tb):
        try:
            sys.excepthook(kind, value, tb)
        except BaseException:
            traceback.print_exception(kind, value, tb)

    def run(source):
        # Each call behaves like a fresh "python script.py" in /workspace; the
        # interpreter itself is reused.
        os.chdir("/workspace")
        os.environ.clear()
        os.environ.update(base_environ)
        sys.argv = [filename]
        sys.path[:] = ["/workspace", *base_path]
        sys.stdin = sys.__stdin__ = io.TextIOWrapper(io.BufferedReader(io.FileIO(0, "r", closefd=False)), encoding="utf-8", errors="surrogateescape")
        sys.stdout = sys.__stdout__ = io.TextIOWrapper(io.FileIO(1, "w", closefd=False), encoding="utf-8", errors="surrogateescape", write_through=True)
        sys.stderr = sys.__stderr__ = io.TextIOWrapper(io.FileIO(2, "w", closefd=False), encoding="utf-8", errors="backslashreplace", write_through=True)
        sys.excepthook = sys.__excepthook__
        importlib.invalidate_caches()
        main = types.ModuleType("__main__")
        main.__file__ = filename
        main.__builtins__ = builtins
        sys.modules["__main__"] = main
        linecache.cache[filename] = (len(source), None, source.splitlines(True), filename)
        status = 0
        try:
            try:
                code = compile(source, filename, "exec", dont_inherit=True)
            except (SyntaxError, ValueError) as error:
                report(type(error), error.with_traceback(None), None)
                status = 1
            else:
                exec(code, main.__dict__)
        except SystemExit as exc:
            status = exit_status(exc)
        except BaseException as exc:
            # Skip this function's own frame, as the interpreter would.
            tb = exc.__traceback__.tb_next if exc.__traceback__ is not None else None
            report(type(exc), exc.with_traceback(tb), tb)
            status = 1
        try:
            atexit._run_exitfuncs()
        except BaseException:
            pass
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except BaseException:
                pass
        for name in list(sys.modules):
            if name not in base_modules:
                del sys.modules[name]
        sys.modules["__main__"] = base_main
        linecache.cache.pop(filename, None)
        return status

    return run

__circulusd_setup()
`;

interface ActiveRun {
  readonly id: number;
  readonly stdin: Uint8Array;
  stdinOffset: number;
  readonly forwarded: [number, number];
}

let active: ActiveRun | null = null;

function forward(stream: 0 | 1, buffer: Uint8Array): number {
  const run = active;
  // Output from something the script left running (an asyncio callback) after its call ended is dropped.
  if (run === null) return buffer.length;
  const room = config.outputLimitBytes - run.forwarded[stream];
  if (room > 0) {
    const chunk = buffer.subarray(0, Math.min(room, buffer.length));
    run.forwarded[stream] += chunk.length;
    send({ type: "output", id: run.id, stream: stream === 0 ? "stdout" : "stderr", data: Buffer.from(chunk).toString("base64") });
  }
  return buffer.length;
}

function workspaceUsage(directory: string): number {
  let total = 0;
  let entries: string[];
  try {
    entries = readdirSync(directory);
  } catch {
    return 0;
  }
  for (const entry of entries) {
    const path = join(directory, entry);
    let stats: Stats;
    try {
      stats = lstatSync(path);
    } catch {
      continue;
    }
    if (stats.isDirectory()) total += workspaceUsage(path);
    else if (stats.isFile()) total += stats.size;
  }
  return total;
}

const loadStarted = Date.now();
try {
  const { loadPyodide } = (await import(pathToFileURL(join(config.pyodideDirectory, "pyodide.mjs")).href)) as {
    loadPyodide(options: Record<string, unknown>): Promise<PyodideApi>;
  };
  const pyodide = await loadPyodide({
    indexURL: config.pyodideDirectory + sep,
    // Python's `js` module: an empty object instead of this process's globals.
    jsglobals: Object.create(null),
    env: { HOME: "/workspace", LANG: "C.UTF-8" },
    stdout: (line: string) => console.error(line),
    stderr: (line: string) => console.error(line),
  });
  pyodide.FS.mkdirTree("/workspace");
  pyodide.mountNodeFS("/workspace", config.workspace);
  pyodide.setStdin({
    isatty: false,
    read(buffer) {
      const run = active;
      if (run === null) return 0;
      const count = Math.min(buffer.length, run.stdin.length - run.stdinOffset);
      buffer.set(run.stdin.subarray(run.stdinOffset, run.stdinOffset + count));
      run.stdinOffset += count;
      return count;
    },
  });
  pyodide.setStdout({ isatty: false, write: (buffer) => forward(0, buffer) });
  pyodide.setStderr({ isatty: false, write: (buffer) => forward(1, buffer) });

  // A guard against a script filling the host disk by accident; Python could
  // undo it through the FFI, like everything else inside this process.
  const nodefs = pyodide.FS.filesystems.NODEFS.stream_ops;
  const write = nodefs.write;
  const ErrnoError = pyodide.FS.ErrnoError;
  let used = 0;
  nodefs.write = function guardedWrite(this: unknown, stream, buffer, offset, length, position) {
    const size = fstatSync(stream.nfd).size;
    const growth = Math.max(0, position + length - size);
    if (growth > 0 && used + growth > config.workspaceLimitBytes) throw new ErrnoError(ENOSPC);
    const written = write.call(this, stream, buffer, offset, length, position);
    used += Math.max(0, position + written - size);
    return written;
  };
  const resetUsage = (): void => {
    used = workspaceUsage(config.workspace);
  };
  const runner = pyodide.runPython(BOOTSTRAP) as Runner;
  const pythonVersion = String(pyodide.runPython("import sys; sys.version.split()[0]"));
  process.stdin.setEncoding("utf8");
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  lines.on("line", async (line) => {
    let request: { type?: unknown; id?: unknown; code?: unknown; stdin?: unknown };
    try {
      request = JSON.parse(line) as typeof request;
    } catch {
      fatal(null, "malformed request");
      return;
    }
    if (active !== null) {
      fatal(null, "a run is already in progress");
      return;
    }
    if (request.type !== "run" || typeof request.id !== "number" || typeof request.code !== "string" || typeof request.stdin !== "string") {
      fatal(null, "malformed request");
      return;
    }
    const id = request.id;
    resetUsage();
    active = { id, stdin: Buffer.from(request.stdin, "utf8"), stdinOffset: 0, forwarded: [0, 0] };
    let exitCode: number;
    try {
      exitCode = await runner.callPromising(request.code);
    } catch (error) {
      // Only an interpreter failure (Pyodide's fatal error, a stack overflow
      // in JavaScript) gets here; user exceptions are handled in Python.
      active = null;
      fatal(id, error instanceof Error ? error.message : String(error));
      return;
    }
    active = null;
    send({ type: "done", id, exitCode });
  });
  lines.on("close", () => process.exit(0));
  // Between runs the event loop is free; if it stops answering, something a
  // script left behind (an asyncio callback) is spinning, and the parent stops
  // this process instead of letting it burn a core until the idle timeout.
  setInterval(() => {
    if (active === null) send({ type: "heartbeat" });
  }, 1_000);
  send({ type: "ready", pyodide: pyodide.version, python: pythonVersion, loadMs: Date.now() - loadStarted });
} catch (error) {
  fatal(null, `pyodide failed to load: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`);
}

function fatal(id: number | null, message: string): void {
  console.error(message);
  active = null;
  // The interpreter's state is unknown; the parent starts a new process for the next call.
  process.stdin.pause();
  process.stdout.write(`${JSON.stringify({ type: "fatal", id, message: message.slice(0, 4000) })}\n`, () => process.exit(70));
}
