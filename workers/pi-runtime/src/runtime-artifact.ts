import { digestBytes, digestStructuredValue, parseDigest, type Digest, type NormalizedValue } from "@circulusd/protocol-types";

import { encodePiGenesisConfiguration } from "./genesis.ts";
import type { PiAgentCoreAdapterConfiguration } from "./pi-agent-core-adapter.ts";
import { exactRecord } from "./validation.ts";

// Shared by the genesis and execution Loader compositions. Each caller turns
// any failure here into its own INVALID_CONFIGURATION error.

const typedArrayPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const bufferGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "buffer")!.get!;
const lengthGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "byteLength")!.get!;
const offsetGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "byteOffset")!.get!;
const maximumModuleBytes = 8 * 1_048_576;
const maximumBundleBytes = 32 * 1_048_576;

function rejected(): never {
  throw new Error("Pi runtime artifact is invalid");
}

/** Copies a caller-owned byte view. The view's geometry is read through the
 * intrinsic accessors, so an own property cannot misreport it. */
export function ownedBytes(value: unknown, minimum: number, maximum: number): Uint8Array {
  if (!(value instanceof Uint8Array) || Object.getPrototypeOf(value) !== Uint8Array.prototype) rejected();
  const buffer = bufferGetter.call(value) as ArrayBuffer;
  const length = lengthGetter.call(value) as number;
  const offset = offsetGetter.call(value) as number;
  if (!(buffer instanceof ArrayBuffer) || Object.getPrototypeOf(buffer) !== ArrayBuffer.prototype ||
      length < minimum || length > maximum) rejected();
  return new Uint8Array(new Uint8Array(buffer, offset, length));
}

export function plainArray(value: unknown, maximum: number): readonly unknown[] {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || value.length > maximum ||
      Reflect.ownKeys(value).length !== value.length + 1) rejected();
  return Array.from({ length: value.length }, (_, index) => {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (!descriptor?.enumerable || !("value" in descriptor)) rejected();
    return descriptor.value;
  });
}

export interface RuntimeArtifactProfile {
  /** Field path prefix for validation errors, e.g. "execution". */
  readonly path: string;
  readonly celldCommit: string;
  readonly coreModule: string;
  readonly entryModule: string;
  readonly entrySource: string;
  readonly configurationDomain: string;
  readonly artifactDomain: string;
}

export interface RuntimeArtifactSnapshot {
  readonly runtimeRevisionDigest: Digest;
  readonly artifactDigest: Digest;
  readonly configurationDigest: Digest;
  readonly configuration: NormalizedValue;
  readonly modules: Readonly<Record<string, string>>;
  readonly compatibilityDate: string;
  readonly compatibilityFlags: readonly string[];
}

/**
 * Validates a runtime definition, copies every caller-owned value before the
 * first hash, and computes the artifact digest that a signed runtime mapping
 * pins. It neither verifies a mapping nor loads a Worker.
 */
export async function snapshotRuntimeArtifact(value: unknown, profile: RuntimeArtifactProfile): Promise<RuntimeArtifactSnapshot> {
  const runtime = exactRecord(value, ["runtimeRevisionDigest", "adapterAbiVersion", "checkpointSchemaVersion",
    "compatibilityDate", "compatibilityFlags", "mainModule", "modules", "configuration"], [], `${profile.path}.runtime`, "INVALID_CONFIGURATION");
  const revision = parseDigest(runtime.runtimeRevisionDigest);
  if (runtime.adapterAbiVersion !== 2 || runtime.checkpointSchemaVersion !== 2 || runtime.mainModule !== profile.entryModule ||
      typeof runtime.compatibilityDate !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(runtime.compatibilityDate)) rejected();
  const date = runtime.compatibilityDate;
  const parsedDate = new Date(`${date}T00:00:00.000Z`);
  if (!Number.isFinite(parsedDate.getTime()) || parsedDate.toISOString().slice(0, 10) !== date) rejected();
  const flags = plainArray(runtime.compatibilityFlags, 256).map((flag) => {
    if (typeof flag !== "string" || !/^[a-z][a-z0-9_]{0,63}$/.test(flag)) rejected();
    return flag;
  }).sort();
  if (new Set(flags).size !== flags.length) rejected();
  const configuration = encodePiGenesisConfiguration(runtime.configuration as PiAgentCoreAdapterConfiguration);
  const candidates = plainArray(runtime.modules, 256);
  if (candidates.length < 2) rejected();
  const seen = new Set<string>();
  let totalBytes = 0;
  // Every caller-owned value is copied before the first hash or verifier wait.
  const modules = candidates.map((candidate) => {
    const module = exactRecord(candidate, ["specifier", "bytes", "digest"], [], `${profile.path}.module`, "INVALID_CONFIGURATION");
    if (typeof module.specifier !== "string" || module.specifier.length > 256 ||
        !/^[a-zA-Z0-9_/-]+\.m?js$/.test(module.specifier) || seen.has(module.specifier)) rejected();
    const bytes = ownedBytes(module.bytes, 1, Math.min(maximumModuleBytes, maximumBundleBytes - totalBytes));
    totalBytes += bytes.byteLength;
    seen.add(module.specifier);
    const source = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    return { specifier: module.specifier, bytes, source, digest: parseDigest(module.digest) };
  }).sort((left, right) => left.specifier < right.specifier ? -1 : left.specifier > right.specifier ? 1 : 0);
  if (!seen.has(profile.coreModule) ||
      modules.find((module) => module.specifier === profile.entryModule)?.source !== profile.entrySource) rejected();
  for (const module of modules) if (await digestBytes(module.bytes) !== module.digest) rejected();
  const configurationDigest = await digestStructuredValue(profile.configurationDomain, 1, configuration);
  const artifactDigest = await digestStructuredValue(profile.artifactDomain, 1, {
    celldCommit: profile.celldCommit, adapterAbiVersion: 2, checkpointSchemaVersion: 2,
    compatibilityDate: date, compatibilityFlags: flags, mainModule: profile.entryModule,
    modules: modules.map((module) => ({ specifier: module.specifier, digest: module.digest })), configuration,
  });
  const moduleMap: Record<string, string> = Object.create(null);
  for (const module of modules) moduleMap[module.specifier] = module.source;
  return { runtimeRevisionDigest: revision, artifactDigest, configurationDigest, configuration,
    modules: moduleMap, compatibilityDate: date, compatibilityFlags: flags };
}
