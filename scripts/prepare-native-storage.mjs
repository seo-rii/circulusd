#!/usr/bin/env node
// Prepare a local deployment project only. No credentials, target service or
// bucket are discovered, and this command never deploys or grants admission.
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { parseArguments, readPrivateFile, requireAbsentOutput, sha256, writePrivateDirectory } from "./lib/private-io.mjs";

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const celldCommit = "89e4ffc53a14ecb496d2ca5014ff9d19b0061ad9";
const wrapperVersion = "circulusd.native-storage-qualification-wrapper/v1";
const maximumConfigurationBytes = 65536;
const maxima = Object.freeze({ maxStateBytes: 16 << 20, maxReceiptResponseBytes: 4 << 20,
  maxCapabilityClaims: 64, maxCapabilityClaimBytes: 1 << 20, maxReceiptLookups: 64,
  maxReceiptWrites: 64, maxTransactionBytes: 32 << 20 });
// Exact modeled flags from the pinned celld cloudflare-compat contract. An
// accepted but ignored compatibility flag must not silently enter this bundle.
const supportedFlags = new Set(["delete_all_deletes_alarm", "fetcher_no_get_put_delete", "js_rpc",
  "sqlite_vec", "websocket_standard_binary_type"]);
const configurationFields = ["schemaVersion", "keyId", "rootKeyHex", "bounds", "timeoutMs",
  "compatibilityDate", "compatibilityFlags"];
const reservedProbePaths = ["/circulusd/native-storage/v1/production:probe", "/circulusd/state/v1/production:probe"];
function invalid() { throw new Error("Invalid preparation input."); }
function exactObject(value, fields) {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype ||
      Object.keys(value).length !== fields.length || fields.some((key) => !Object.hasOwn(value, key))) invalid();
}
function readPrivateConfiguration(filename) {
  return readPrivateFile(filename, maximumConfigurationBytes, invalid, (ownedBytes) => {
    const configurationDigest = sha256(ownedBytes);
    const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(ownedBytes));
    exactObject(value, configurationFields);
    if (value.schemaVersion !== 1 || typeof value.keyId !== "string" || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(value.keyId) ||
        typeof value.rootKeyHex !== "string" || !/^[0-9a-f]{64}$/.test(value.rootKeyHex) ||
        !Number.isSafeInteger(value.timeoutMs) || value.timeoutMs < 1 || value.timeoutMs > 30000) invalid();
    exactObject(value.bounds, Object.keys(maxima));
    const bounds = {};
    for (const [key, maximum] of Object.entries(maxima)) {
      const bound = value.bounds[key];
      if (!Number.isSafeInteger(bound) || bound < 1 || bound > maximum) invalid();
      bounds[key] = bound;
    }
    if (typeof value.compatibilityDate !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value.compatibilityDate)) invalid();
    const date = new Date(`${value.compatibilityDate}T00:00:00.000Z`);
    if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== value.compatibilityDate) invalid();
    if (!Array.isArray(value.compatibilityFlags) || value.compatibilityFlags.length > supportedFlags.size) invalid();
    let previous = "";
    const flags = [];
    for (const flag of value.compatibilityFlags) {
      if (typeof flag !== "string" || !supportedFlags.has(flag) || flag <= previous) invalid();
      previous = flag; flags.push(flag);
    }
    return { configurationDigest, keyId: value.keyId, rootKey: Array.from(Buffer.from(value.rootKeyHex, "hex")),
      bounds: Object.freeze(bounds), timeoutMs: value.timeoutMs, compatibilityDate: value.compatibilityDate,
      compatibilityFlags: Object.freeze(flags) };
  });
}
function wrapperSource(config) {
  // These static values are intentionally private. No native signing key,
  // descriptor, proof fixture, or caller-supplied module enters the wrapper.
  return `import { DurableObject } from "cloudflare:workers";
import { createNativeStorageWorker, createNativeStorageDurableObjectClass } from "./workers/state-app/src/native-storage/worker.ts";
const config = Object.freeze({ keyId: ${JSON.stringify(config.keyId)}, rootKey: new Uint8Array(${JSON.stringify(config.rootKey)}), bounds: Object.freeze(${JSON.stringify(config.bounds)}), timeoutMs: ${config.timeoutMs} });
const worker = createNativeStorageWorker(config);
export const NativeStorageQualificationCell = createNativeStorageDurableObjectClass(DurableObject, config);
export default { fetch(request, environment) {
  if (${JSON.stringify(reservedProbePaths)}.includes(new URL(request.url).pathname)) {
    return Promise.resolve(new Response(null, { status: 404, headers: { "cache-control": "no-store" } }));
  }
  return worker.fetch(request, environment);
} };
`;
}
async function prepare(input) {
  // Every input and the complete in-memory bundle are validated before any
  // output directory is created. Existing outputs are never overwritten.
  const config = readPrivateConfiguration(input.configuration);
  requireAbsentOutput(input.output, invalid);
  let result;
  try {
    result = await build({ stdin: { contents: wrapperSource(config), resolveDir: repository,
      sourcefile: "native-storage-qualification-wrapper.mjs", loader: "js" }, bundle: true, format: "esm",
      platform: "browser", target: "es2022", external: ["cloudflare:workers"], write: false,
      sourcemap: false, metafile: true, logLevel: "silent", legalComments: "none" });
  } finally { config.rootKey.fill(0); }
  if (result.outputFiles.length !== 1 || result.outputFiles[0].contents.byteLength > (32 << 20)) invalid();
  for (const output of Object.values(result.metafile.outputs)) {
    if (output.imports.some((entry) => entry.external && entry.path !== "cloudflare:workers")) invalid();
  }
  const bundle = result.outputFiles[0].contents, bundleDigest = sha256(bundle);
  const wrangler = { name: "circulusd-native-storage-qualification", main: "native-storage.mjs",
    compatibility_date: config.compatibilityDate, compatibility_flags: config.compatibilityFlags,
    durable_objects: { bindings: [{ name: "NATIVE_STORAGE", class_name: "NativeStorageQualificationCell" }] },
    migrations: [{ tag: "v1-native-storage-qualification", new_sqlite_classes: ["NativeStorageQualificationCell"] }] };
  const manifest = { schemaVersion: 1, wrapperVersion, celldCommit, configurationDigest: config.configurationDigest,
    bundleDigest, qualification: "PREPARATION_ONLY", admissionReady: false, stockCelldSufficient: false,
    nativeProbe: "NATIVE_HOST_REQUIRED_WORKER_RETURNS_UNSIGNED_404" };
  const files = { "native-storage.mjs": bundle, "wrangler.json": `${JSON.stringify(wrangler, null, 2)}\n`,
    "manifest.json": `${JSON.stringify(manifest, null, 2)}\n` };
  writePrivateDirectory(input.output, files, invalid);
  return { bundleDigest, qualification: "PREPARATION_ONLY", admissionReady: false };
}

try {
  if (process.platform !== "linux") invalid();
  const result = await prepare(parseArguments(process.argv.slice(2), invalid));
  process.stdout.write(`${JSON.stringify(result)}\n`);
} catch {
  // Do not print argv, config, esbuild diagnostics, stack traces or underlying
  // filesystem errors: any of them may contain private paths or key material.
  process.stderr.write("Native storage preparation failed. Use --config <private-json-file> --output <new-directory>.\n");
  process.exitCode = 1;
}
