#!/usr/bin/env node
// Prepare one private local project. This command discovers no services,
// deploys nothing, and cannot sign or grant native production authority.
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { parseArguments, readPrivateFile, requireAbsentOutput, sha256, writePrivateDirectory } from "./lib/private-io.mjs";

// The Audit cell's own key rule. It is compiled with esbuild, like the bundle
// below, because importing the TypeScript source directly needs Node's type
// stripping, which is experimental on the pinned Node and warns on stderr.
const { isCanonicalPrimeOrderEd25519PublicKey } = await (async () => {
  const compiled = await build({
    entryPoints: [fileURLToPath(new URL("../workers/state-app/src/control/ed25519-key.ts", import.meta.url))],
    bundle: true, format: "esm", platform: "neutral", target: "es2022", write: false, logLevel: "silent" });
  if (compiled.outputFiles.length !== 1) throw new Error("ed25519-key.ts did not compile to one module");
  return import(`data:text/javascript;base64,${Buffer.from(compiled.outputFiles[0].contents).toString("base64")}`);
})();

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const celldCommit = "89e4ffc53a14ecb496d2ca5014ff9d19b0061ad9";
const wrapperVersion = "circulusd.native-state-app-preparation-wrapper/v1";
const maximumConfigurationBytes = 65536;
const maxima = Object.freeze({ maxStateBytes: 16 << 20, maxReceiptResponseBytes: 4 << 20,
  maxCapabilityClaims: 64, maxCapabilityClaimBytes: 1 << 20, maxReceiptLookups: 64,
  maxReceiptWrites: 64, maxTransactionBytes: 32 << 20 });
const supportedFlags = new Set(["delete_all_deletes_alarm", "fetcher_no_get_put_delete", "js_rpc",
  "sqlite_vec", "websocket_standard_binary_type"]);
const roles = Object.freeze({ read: "INGRESS", dispatchStart: "DISPATCH_START", admission: "ADMISSION", broker: "BROKER" });
const bindings = Object.freeze([
  { name: "SESSION_CELL", class_name: "SessionCell" },
  { name: "WORKSPACE_CELL", class_name: "WorkspaceCell" },
  { name: "USER_CELL", class_name: "UserCell" },
  { name: "EXTENSION_STATE_CELL", class_name: "ExtensionStateCell" },
  { name: "CAPABILITY_GENERATION_CELL", class_name: "CapabilityGenerationCell" },
  { name: "AUDIT_CELL", class_name: "AuditCell" },
  { name: "NATIVE_STORAGE", class_name: "NativeStorageQualificationCell" },
]);
const reservedProbePaths = ["/circulusd/native-storage/v1/production:probe", "/circulusd/state/v1/production:probe"];
function invalid() { throw new Error("Invalid preparation input."); }
function exactObject(value, fields) {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype ||
      Object.keys(value).length !== fields.length || fields.some((key) => !Object.hasOwn(value, key))) invalid();
}
function integer(value, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) invalid();
}
function credential(value, ids, materials, storage = false) {
  exactObject(value, ["keyId", "rootKeyHex"]);
  if (typeof value.keyId !== "string" || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(value.keyId) ||
      typeof value.rootKeyHex !== "string" || !/^[0-9a-f]+$/.test(value.rootKeyHex) ||
      value.rootKeyHex.length % 2 !== 0 || value.rootKeyHex.length < 64 || value.rootKeyHex.length > (storage ? 64 : 512) ||
      ids.has(value.keyId) || materials.has(value.rootKeyHex)) invalid();
  ids.add(value.keyId); materials.add(value.rootKeyHex);
  return { keyId: value.keyId, rootKeyHex: value.rootKeyHex };
}
// The Audit cell's pinned checkpoint signer keys, checked as the cell checks
// them. Public keys, so they go into wrangler.json vars, not the bundle.
function auditCheckpointKeys(value) {
  exactObject(value, ["keys"]);
  if (!Array.isArray(value.keys) || value.keys.length < 1 || value.keys.length > 8) invalid();
  const ids = new Set(), keys = new Set();
  return { keys: value.keys.map((key) => {
    exactObject(key, ["keyId", "publicKeyHex"]);
    if (typeof key.keyId !== "string" || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(key.keyId) ||
        typeof key.publicKeyHex !== "string" || !/^[0-9a-f]{64}$/.test(key.publicKeyHex) ||
        ids.has(key.keyId) || keys.has(key.publicKeyHex) ||
        !isCanonicalPrimeOrderEd25519PublicKey(Buffer.from(key.publicKeyHex, "hex"))) invalid();
    ids.add(key.keyId); keys.add(key.publicKeyHex);
    return { keyId: key.keyId, publicKeyHex: key.publicKeyHex };
  }) };
}
function validateConfiguration(value, configurationDigest) {
  const hasAuditCheckpointKeys = value !== null && typeof value === "object" && Object.hasOwn(value, "auditCheckpointKeys");
  exactObject(value, ["schemaVersion", "compatibilityDate", "compatibilityFlags", "ingressCredentials",
    "admissionPolicy", "brokerPolicy", "nativeStorage", ...(hasAuditCheckpointKeys ? ["auditCheckpointKeys"] : [])]);
  if (value.schemaVersion !== 1) invalid();
  if (typeof value.compatibilityDate !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value.compatibilityDate)) invalid();
  const date = new Date(`${value.compatibilityDate}T00:00:00.000Z`);
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== value.compatibilityDate) invalid();
  if (!Array.isArray(value.compatibilityFlags) || value.compatibilityFlags.length > supportedFlags.size) invalid();
  let previous = "";
  for (const flag of value.compatibilityFlags) {
    if (typeof flag !== "string" || !supportedFlags.has(flag) || flag <= previous) invalid();
    previous = flag;
  }
  // The served ingress invokes existing CELL RPC methods, not fetch adapters.
  if (!value.compatibilityFlags.includes("js_rpc")) invalid();
  exactObject(value.ingressCredentials, Object.keys(roles));
  const ids = new Set(), materials = new Set(), ingressEnvironment = {};
  for (const [role, suffix] of Object.entries(roles)) {
    const configured = value.ingressCredentials[role];
    exactObject(configured, ["current", "previous"]);
    for (const [generation, key] of Object.entries(configured)) {
      if (generation === "previous" && key === null) continue;
      const retained = credential(key, ids, materials);
      const prefix = `CIRCULUSD_STATE_${suffix}_${generation.toUpperCase()}`;
      ingressEnvironment[`${prefix}_KEY_ID`] = retained.keyId;
      ingressEnvironment[`${prefix}_KEY`] = retained.rootKeyHex;
    }
  }
  // maxTurnWallClockMs is optional (the state app defaults it to two hours) and
  // must exceed the lease TTL, as in workers/state-app/src/host/admission.ts.
  exactObject(value.admissionPolicy, Object.hasOwn(value.admissionPolicy ?? {}, "maxTurnWallClockMs")
    ? ["turnLeaseTTLms", "maxTurnWallClockMs"] : ["turnLeaseTTLms"]);
  integer(value.admissionPolicy.turnLeaseTTLms, 300000);
  if (Object.hasOwn(value.admissionPolicy, "maxTurnWallClockMs")) {
    integer(value.admissionPolicy.maxTurnWallClockMs, 86400000);
    if (value.admissionPolicy.maxTurnWallClockMs <= value.admissionPolicy.turnLeaseTTLms) invalid();
  }
  exactObject(value.brokerPolicy, ["engineStepLimits", "preparationTTLms"]);
  exactObject(value.brokerPolicy.engineStepLimits, ["maximumEvents", "maximumEphemeralBytes", "maximumWallClockMs"]);
  if (value.brokerPolicy.engineStepLimits.maximumEvents !== 1) invalid();
  integer(value.brokerPolicy.engineStepLimits.maximumEphemeralBytes);
  integer(value.brokerPolicy.engineStepLimits.maximumWallClockMs);
  integer(value.brokerPolicy.preparationTTLms);
  exactObject(value.nativeStorage, ["keyId", "rootKeyHex", "bounds", "timeoutMs"]);
  const storageCredential = credential({ keyId: value.nativeStorage.keyId, rootKeyHex: value.nativeStorage.rootKeyHex }, ids, materials, true);
  integer(value.nativeStorage.timeoutMs, 30000);
  exactObject(value.nativeStorage.bounds, Object.keys(maxima));
  for (const [key, maximum] of Object.entries(maxima)) integer(value.nativeStorage.bounds[key], maximum);
  return { configurationDigest, compatibilityDate: value.compatibilityDate,
    compatibilityFlags: [...value.compatibilityFlags], ingressEnvironment,
    admissionPolicy: structuredClone(value.admissionPolicy), brokerPolicy: structuredClone(value.brokerPolicy),
    auditCheckpointKeys: hasAuditCheckpointKeys ? auditCheckpointKeys(value.auditCheckpointKeys) : null,
    nativeStorage: { keyId: storageCredential.keyId, rootKey: Array.from(Buffer.from(storageCredential.rootKeyHex, "hex")),
      bounds: structuredClone(value.nativeStorage.bounds), timeoutMs: value.nativeStorage.timeoutMs } };
}
function readPrivateConfiguration(filename) {
  return readPrivateFile(filename, maximumConfigurationBytes, invalid, (ownedBytes) =>
    validateConfiguration(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(ownedBytes)), sha256(ownedBytes)));
}
function wrapperSource(config) {
  return `import { DurableObject } from "cloudflare:workers";
import stateWorker from "./workers/state-app/src/host/worker.ts";
export { AuditCell, CapabilityGenerationCell, ExtensionStateCell, SessionCell, UserCell, WorkspaceCell } from "./workers/state-app/src/host/worker.ts";
import { createNativeStorageWorker, createNativeStorageDurableObjectClass } from "./workers/state-app/src/native-storage/worker.ts";
import { TRANSACTION_PATH } from "./workers/state-app/src/native-storage/codec.ts";
const ingressCredentials = Object.freeze(${JSON.stringify(config.ingressEnvironment)});
const storageConfig = Object.freeze({ keyId: ${JSON.stringify(config.nativeStorage.keyId)}, rootKey: new Uint8Array(${JSON.stringify(config.nativeStorage.rootKey)}), bounds: Object.freeze(${JSON.stringify(config.nativeStorage.bounds)}), timeoutMs: ${config.nativeStorage.timeoutMs} });
const storageWorker = createNativeStorageWorker(storageConfig);
export const NativeStorageQualificationCell = createNativeStorageDurableObjectClass(DurableObject, storageConfig);
function namespaceSnapshot(environment) {
  if (!environment || typeof environment !== "object") return null;
  const retained = Object.create(null), identities = new Set();
  for (const name of ${JSON.stringify(bindings.map((binding) => binding.name))}) {
    const namespace = environment[name];
    if (!namespace || typeof namespace !== "object" || typeof namespace.idFromName !== "function" ||
        typeof namespace.get !== "function" || identities.has(namespace)) return null;
    identities.add(namespace); retained[name] = namespace;
  }
  if (typeof retained.SESSION_CELL.getByName !== "function") return null;
  return Object.freeze(retained);
}
export default { fetch(request, environment) {
  const pathname = new URL(request.url).pathname;
  if (${JSON.stringify(reservedProbePaths)}.includes(pathname)) {
    return Promise.resolve(new Response(null, { status: 404, headers: { "cache-control": "no-store" } }));
  }
  const namespaces = namespaceSnapshot(environment);
  if (namespaces === null) return Promise.resolve(new Response(null, { status: 503, headers: { "cache-control": "no-store" } }));
  if (pathname === TRANSACTION_PATH) return storageWorker.fetch(request, Object.freeze({ NATIVE_STORAGE: namespaces.NATIVE_STORAGE }));
  return stateWorker.fetch(request, Object.freeze({ ...ingressCredentials, SESSION_CELL: namespaces.SESSION_CELL }));
} };
`;
}
async function prepare(input) {
  const config = readPrivateConfiguration(input.configuration);
  requireAbsentOutput(input.output, invalid);
  let result;
  try {
    result = await build({ stdin: { contents: wrapperSource(config), resolveDir: repository,
      sourcefile: "native-state-app-preparation-wrapper.mjs", loader: "js" }, bundle: true, format: "esm",
      platform: "browser", target: "es2022", external: ["cloudflare:workers"], write: false,
      sourcemap: false, metafile: true, logLevel: "silent", legalComments: "none" });
  } finally { config.nativeStorage.rootKey.fill(0); }
  if (result.outputFiles.length !== 1 || result.outputFiles[0].contents.byteLength > (32 << 20)) invalid();
  for (const output of Object.values(result.metafile.outputs)) {
    if (output.imports.some((entry) => entry.external && entry.path !== "cloudflare:workers")) invalid();
  }
  const bundle = result.outputFiles[0].contents, bundleDigest = sha256(bundle);
  const wrangler = { name: "circulusd-native-state-app", main: "native-state-app.mjs",
    compatibility_date: config.compatibilityDate, compatibility_flags: config.compatibilityFlags,
    vars: { CIRCULUSD_STATE_ADMISSION_POLICY: JSON.stringify(config.admissionPolicy),
      CIRCULUSD_STATE_BROKER_POLICY: JSON.stringify(config.brokerPolicy),
      ...(config.auditCheckpointKeys === null ? {}
        : { CIRCULUSD_STATE_AUDIT_CHECKPOINT_KEYS: JSON.stringify(config.auditCheckpointKeys) }) },
    durable_objects: { bindings },
    migrations: [{ tag: "v1-native-state-app-qualification", new_sqlite_classes: bindings.map((binding) => binding.class_name) }] };
  const manifest = { schemaVersion: 1, wrapperVersion, celldCommit, configurationDigest: config.configurationDigest,
    bundleDigest, qualification: "PREPARATION_ONLY", admissionReady: false, stockCelldSufficient: false,
    nativeProbe: "NATIVE_HOST_REQUIRED_WORKER_RETURNS_UNSIGNED_404", cells: bindings.map((binding) => binding.class_name),
    ingressRoles: Object.keys(roles), nativeStorageQualificationIncluded: true };
  const files = { "native-state-app.mjs": bundle, "wrangler.json": `${JSON.stringify(wrangler, null, 2)}\n`,
    "manifest.json": `${JSON.stringify(manifest, null, 2)}\n` };
  writePrivateDirectory(input.output, files, invalid);
  return { bundleDigest, qualification: "PREPARATION_ONLY", admissionReady: false };
}

try {
  if (process.platform !== "linux") invalid();
  process.stdout.write(`${JSON.stringify(await prepare(parseArguments(process.argv.slice(2), invalid)))}\n`);
} catch {
  // No argv, configuration, bundler diagnostic or filesystem error is printed.
  process.stderr.write("Native state-app preparation failed. Use --config <private-json-file> --output <new-directory>.\n");
  process.exitCode = 1;
}
