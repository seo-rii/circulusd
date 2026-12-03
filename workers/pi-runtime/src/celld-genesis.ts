import { digestStructuredValue, type Digest } from "@circulusd/protocol-types";

import { PiRuntimeError } from "./errors.ts";
import {
  assertPiGenesisBinding,
  snapshotPiGenesisRequest,
  snapshotPiGenesisScope,
  validatePiGenesisResult,
  type PiGenesisEnvironment,
  type PiGenesisRequest,
  type PiGenesisResult,
  type PiGenesisScope,
} from "./genesis.ts";
import type { PiAgentCoreAdapterConfiguration } from "./pi-agent-core-adapter.ts";
import { snapshotRuntimeArtifact, type RuntimeArtifactProfile, type RuntimeArtifactSnapshot } from "./runtime-artifact.ts";
import { exactRecord } from "./validation.ts";

export const CELLD_GENESIS_COMMIT = "89e4ffc53a14ecb496d2ca5014ff9d19b0061ad9";
export const PI_GENESIS_CORE_MODULE = "circulusd/pi-genesis-core.mjs";
export const PI_GENESIS_ENTRY_MODULE = "circulusd/pi-genesis-entry.mjs";
export const PI_GENESIS_ENTRY_SOURCE =
  'import { WorkerEntrypoint } from "cloudflare:workers";\n' +
  `import { createPiGenesisEntrypointClass } from "${PI_GENESIS_CORE_MODULE}";\n` +
  'export default createPiGenesisEntrypointClass(WorkerEntrypoint);\n';

export interface PiGenesisRuntimeModule {
  readonly specifier: string;
  readonly bytes: Uint8Array;
  readonly digest: Digest;
}

export interface PiGenesisRuntimeDefinition {
  readonly runtimeRevisionDigest: Digest;
  readonly adapterAbiVersion: 2;
  readonly checkpointSchemaVersion: 2;
  readonly compatibilityDate: string;
  readonly compatibilityFlags: readonly string[];
  readonly mainModule: typeof PI_GENESIS_ENTRY_MODULE;
  readonly modules: readonly PiGenesisRuntimeModule[];
  readonly configuration: PiAgentCoreAdapterConfiguration;
}

// The trusted composition supplies a verifier for its signed immutable mapping
// from the Session runtime revision to these exact modules/configuration. A
// self-reported digest is insufficient. This port does not attest the celld
// binary, storage, isolation or native engine-genesis production capability.
export interface PiGenesisRuntimeVerifier {
  verify(binding: {
    readonly runtimeRevisionDigest: Digest;
    readonly artifactDigest: Digest;
  }): Promise<{ readonly runtimeRevisionDigest: Digest; readonly artifactDigest: Digest }>;
}

export interface CelldGenesisWorkerDefinition {
  readonly mainModule: string;
  readonly modules: Readonly<Record<string, string>>;
  readonly compatibilityDate: string;
  readonly compatibilityFlags: readonly string[];
  readonly env: PiGenesisEnvironment;
  readonly globalOutbound: null;
}

interface CelldGenesisEntrypoint {
  createGenesis(request: PiGenesisRequest): Promise<unknown>;
}

interface CelldGenesisWorker {
  getEntrypoint(): CelldGenesisEntrypoint;
}

// This is pinned celld's actual ABI, rather than SessionHost's module array or
// capability-bearing env. CELLD_WORKER_LOADER supplies this binding; loaded
// workers accept a module-name -> ESM-string map, JSON env and one RPC method.
export interface CelldGenesisLoader {
  get(name: string, getCode: () => Promise<CelldGenesisWorkerDefinition>): CelldGenesisWorker | Promise<CelldGenesisWorker>;
}

interface RuntimeSnapshot {
  readonly environment: PiGenesisEnvironment;
  readonly modules: Readonly<Record<string, string>>;
  readonly compatibilityDate: string;
  readonly compatibilityFlags: readonly string[];
}


function invalidRuntime(): never {
  throw new PiRuntimeError("INVALID_CONFIGURATION", "Pi genesis runtime is invalid or unverified");
}

const runtimeArtifactProfile: RuntimeArtifactProfile = Object.freeze({
  path: "genesis", celldCommit: CELLD_GENESIS_COMMIT, coreModule: PI_GENESIS_CORE_MODULE,
  entryModule: PI_GENESIS_ENTRY_MODULE, entrySource: PI_GENESIS_ENTRY_SOURCE,
  configurationDomain: "circulusd.pi.genesis-configuration", artifactDomain: "circulusd.pi.genesis-runtime-artifact",
});
async function snapshotArtifact(value: PiGenesisRuntimeDefinition): Promise<RuntimeArtifactSnapshot> {
  try { return await snapshotRuntimeArtifact(value, runtimeArtifactProfile); } catch { return invalidRuntime(); }
}

// Compute the exact artifact pinned by an externally signed runtime mapping.
// This shares the source's bounded validation and owns all mutable inputs before
// hashing; it neither verifies a mapping nor loads or attests a native runtime.
export async function piGenesisRuntimeArtifactDigest(runtime: PiGenesisRuntimeDefinition): Promise<Digest> {
  return (await snapshotArtifact(runtime)).artifactDigest;
}

async function snapshotRuntime(scopeValue: PiGenesisScope, value: PiGenesisRuntimeDefinition,
  verifier: PiGenesisRuntimeVerifier): Promise<RuntimeSnapshot> {
  const verify = verifier.verify.bind(verifier);
  const scope = snapshotPiGenesisScope(scopeValue);
  const artifact = await snapshotArtifact(value);
  const { runtimeRevisionDigest: revision, artifactDigest, configurationDigest, configuration } = artifact;
  let attestation: unknown;
  try { attestation = await verify({ runtimeRevisionDigest: revision, artifactDigest }); } catch { invalidRuntime(); }
  const verified = exactRecord(attestation, ["runtimeRevisionDigest", "artifactDigest"], [], "genesis.verifiedRuntime", "INVALID_CONFIGURATION");
  if (verified.runtimeRevisionDigest !== revision || verified.artifactDigest !== artifactDigest) invalidRuntime();
  const environment: PiGenesisEnvironment = { scope, runtimeRevisionDigest: revision, artifactDigest, configurationDigest, configuration };
  // Enforce pinned Loader's 1 MiB JSON environment limit. No capability objects
  // or credentials are passed to the loaded worker; egress remains denied.
  if (new TextEncoder().encode(JSON.stringify(environment)).byteLength > 1_048_576) invalidRuntime();
  return { environment, modules: artifact.modules, compatibilityDate: artifact.compatibilityDate,
    compatibilityFlags: artifact.compatibilityFlags };
}

function checkCancellation(signal?: AbortSignal): void {
  if (signal?.aborted) throw new DOMException("Pi genesis request canceled", "AbortError");
}

// Cancel the caller's wait and remove every listener on completion. Pinned
// celld does not cancel a remote isolate through AbortSignal; its trusted native
// bridge must enforce termination and resource deadlines separately.
function awaitCancelable<T>(operation: () => T | Promise<T>, signal?: AbortSignal): Promise<T> {
  checkCancellation(signal);
  if (signal === undefined) return Promise.resolve().then(operation);
  return new Promise<T>((resolve, reject) => {
    const cleanup = () => signal.removeEventListener("abort", abort);
    const abort = () => { cleanup(); reject(new DOMException("Pi genesis request canceled", "AbortError")); };
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) { abort(); return; }
    Promise.resolve().then(() => { checkCancellation(signal); return operation(); }).then(
      (value) => { cleanup(); if (signal.aborted) abort(); else resolve(value); },
      (error: unknown) => { cleanup(); if (signal.aborted) abort(); else reject(error); },
    );
  });
}

// A concrete executable-genesis operation, deliberately without ProbeProduction.
// A trusted native bridge must bind this operation and its measured Loader to
// an independently signed engine-genesis proof before Go NewServer accepts it.
export class CelldPiGenesisSource {
  readonly #loader: CelldGenesisLoader;
  readonly #runtime: RuntimeSnapshot;

  private constructor(loader: CelldGenesisLoader, runtime: RuntimeSnapshot) {
    this.#loader = loader;
    this.#runtime = runtime;
  }

  static async create(config: { readonly loader: CelldGenesisLoader; readonly verifier: PiGenesisRuntimeVerifier;
    readonly scope: PiGenesisScope; readonly runtime: PiGenesisRuntimeDefinition }): Promise<CelldPiGenesisSource> {
    if (config.loader === null || config.loader === undefined || typeof config.loader.get !== "function" ||
      config.verifier === null || config.verifier === undefined || typeof config.verifier.verify !== "function") invalidRuntime();
    return new CelldPiGenesisSource(config.loader, await snapshotRuntime(config.scope, config.runtime, config.verifier));
  }

  async createGenesis(value: PiGenesisRequest, signal?: AbortSignal): Promise<PiGenesisResult> {
    const request = await snapshotPiGenesisRequest(value);
    assertPiGenesisBinding(request, this.#runtime.environment);
    checkCancellation(signal);
    const workerIdentity = await digestStructuredValue("circulusd.pi.genesis-worker", 1, {
      scope: this.#runtime.environment.scope, runtimeRevisionDigest: this.#runtime.environment.runtimeRevisionDigest,
      artifactDigest: this.#runtime.environment.artifactDigest,
    });
    checkCancellation(signal);
    const definition: CelldGenesisWorkerDefinition = {
      mainModule: PI_GENESIS_ENTRY_MODULE, modules: { ...this.#runtime.modules },
      compatibilityDate: this.#runtime.compatibilityDate, compatibilityFlags: [...this.#runtime.compatibilityFlags],
      env: structuredClone(this.#runtime.environment), globalOutbound: null,
    };
    try {
      const worker = await awaitCancelable(() => this.#loader.get(`pi-genesis/${workerIdentity}`, async () => structuredClone(definition)), signal);
      checkCancellation(signal);
      if (worker === null || typeof worker !== "object" || typeof worker.getEntrypoint !== "function") invalidRuntime();
      const entrypoint = worker.getEntrypoint();
      if (entrypoint === null || typeof entrypoint !== "object" || typeof entrypoint.createGenesis !== "function") invalidRuntime();
      // Caller cancellation bounds this wait; remote isolate termination remains
      // a separate native bridge responsibility because celld does not propagate it.
      const result = await awaitCancelable(() => entrypoint.createGenesis(structuredClone(request)), signal);
      checkCancellation(signal);
      const validated = await validatePiGenesisResult(result, request);
      checkCancellation(signal);
      return validated;
    } catch {
      if (signal?.aborted) throw new DOMException("Pi genesis request canceled", "AbortError");
      throw new PiRuntimeError("INVALID_CHECKPOINT", "Pi genesis worker failed or returned an invalid checkpoint");
    }
  }
}
