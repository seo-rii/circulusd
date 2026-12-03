import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const OPERATIONS = Object.freeze([
  "session.initialize",
  "session.execute",
  "session.read",
  "session.read-blob",
  "session.read-events",
  "workspace.initialize",
  "workspace.execute",
  "workspace.lookup-invocation",
  "user.initialize",
  "user.execute",
  "user.read",
  "extension-state.initialize",
  "extension-state.execute",
  "extension-state.read",
  "capability-generation.initialize",
  "capability-generation.execute",
  "capability-generation.assert-current",
  "audit.initialize",
  "audit.execute",
  "audit.read",
  "audit.status",
]);

const TEST_MODULE_URL = new URL("../test/host.rpc.test.ts", import.meta.url);

/** The module that defines every host RPC cell; its import closure is hashed. */
const SCHEMA_ROOT = "../src/host/cells.ts";

/** Workspace packages imported by name, mapped to their entry module. */
const PACKAGE_ENTRIES = Object.freeze({
  "@circulusd/protocol-types": "../../../packages/protocol-types/src/index.ts",
});

/** Module specifiers that are runtime-provided and have no source here. */
const EXTERNAL_SPECIFIER = /^(?:cloudflare|node):/;

/**
 * Import and re-export declarations start a line, and their binding list holds
 * only identifiers, braces, commas, `*` and `type`/`as`; side-effect and
 * dynamic imports name the module directly.
 */
const IMPORT_SPECIFIERS = [
  /^(?:import|export)\s+[\w\s{},*$]*?\bfrom\s*["']([^"']+)["']/gm,
  /^import\s*["']([^"']+)["']/gm,
  /\bimport\(\s*["']([^"']+)["']\s*\)/g,
];

function relativeToTestModule(url) {
  const testDirectory = new URL(".", TEST_MODULE_URL).pathname.split("/").filter(Boolean);
  const target = url.pathname.split("/").filter(Boolean);
  let common = 0;
  while (
    common < testDirectory.length &&
    common < target.length &&
    testDirectory[common] === target[common]
  ) {
    common += 1;
  }
  return [
    ...testDirectory.slice(common).map(() => ".."),
    ...target.slice(common),
  ].join("/");
}

/**
 * Every source file reachable from SCHEMA_ROOT through static, re-export and
 * dynamic imports, as paths relative to test/host.rpc.test.ts, sorted. Type-only
 * imports count: they define the wire shapes. An unknown bare specifier fails,
 * so a new dependency cannot drop out of the digest unnoticed.
 */
export function schemaSourceFiles() {
  const pending = [SCHEMA_ROOT];
  const seen = new Set();
  while (pending.length > 0) {
    const relativePath = pending.pop();
    if (seen.has(relativePath)) {
      continue;
    }
    seen.add(relativePath);
    const moduleUrl = new URL(relativePath, TEST_MODULE_URL);
    const source = readFileSync(moduleUrl, "utf8");
    for (const [, specifier] of IMPORT_SPECIFIERS.flatMap((pattern) => [...source.matchAll(pattern)])) {
      if (EXTERNAL_SPECIFIER.test(specifier)) {
        continue;
      }
      if (specifier.startsWith("./") || specifier.startsWith("../")) {
        if (!specifier.endsWith(".ts")) {
          throw new Error(`${relativePath} imports ${specifier} without a .ts extension`);
        }
        pending.push(relativeToTestModule(new URL(specifier, moduleUrl)));
      } else if (Object.hasOwn(PACKAGE_ENTRIES, specifier)) {
        pending.push(PACKAGE_ENTRIES[specifier]);
      } else {
        throw new Error(`${relativePath} imports ${specifier}, which the schema digest cannot resolve`);
      }
    }
  }
  return [...seen].sort();
}

export const SCHEMA_SOURCE_FILES = Object.freeze(schemaSourceFiles());

export function computeHostRpcSchemaDigest(operation) {
  if (!OPERATIONS.includes(operation)) {
    throw new TypeError(`unknown state-host RPC operation ${String(operation)}`);
  }
  const hash = createHash("sha256");
  hash.update("circulusd.state-host.rpc-source.v3\0");
  hash.update(`${operation}\0`);
  for (const relativePath of SCHEMA_SOURCE_FILES) {
    let source = readFileSync(new URL(relativePath, TEST_MODULE_URL), "utf8")
      .replaceAll("\r\n", "\n");
    if (relativePath.endsWith("/rpc.ts")) {
      source = source.replaceAll(/sha256:[0-9a-f]{64}/g, "sha256:<derived>");
    }
    hash.update(`${relativePath}\0${Buffer.byteLength(source).toString()}\0`);
    hash.update(source);
    hash.update("\0");
  }
  return `sha256:${hash.digest("hex")}`;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const result = Object.fromEntries(
    OPERATIONS.map((operation) => [operation, computeHostRpcSchemaDigest(operation)]),
  );
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
}
