import { Point } from "@noble/ed25519";
import {
  decodeCanonicalCbor, digestBytes, encodeCanonicalCbor, isDigest, type Digest,
} from "@circulusd/protocol-types";

import { ownedBytes } from "./runtime-artifact.ts";
import { exactRecord } from "./validation.ts";

// Shared by the genesis and execution signed runtime mappings. Each verifier
// turns any failure here into its own INVALID_CONFIGURATION error.

const keyIdPattern = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export interface RuntimeMappingClaims<Commit extends string> {
  readonly schemaVersion: 1;
  readonly celldCommit: Commit;
  readonly adapterAbiVersion: 2;
  readonly checkpointSchemaVersion: 2;
  readonly runtimeRevisionDigest: Digest;
  readonly artifactDigest: Digest;
  readonly keyId: string;
}

export interface RuntimeMappingProfile<Commit extends string> {
  /** Field path prefix for validation errors, e.g. "execution.runtimeMapping". */
  readonly path: string;
  readonly domain: string;
  readonly celldCommit: Commit;
  readonly options: { readonly maxBytes: number; readonly maxDepth: number; readonly maxItems: number };
}

function rejected(): never {
  throw new Error("Pi runtime mapping is invalid or untrusted");
}

function claimsSnapshot<Commit extends string>(value: unknown, profile: RuntimeMappingProfile<Commit>): RuntimeMappingClaims<Commit> {
  const claims = exactRecord(value, ["schemaVersion", "celldCommit", "adapterAbiVersion", "checkpointSchemaVersion",
    "runtimeRevisionDigest", "artifactDigest", "keyId"], [], profile.path, "INVALID_CONFIGURATION");
  if (claims.schemaVersion !== 1 || claims.celldCommit !== profile.celldCommit || claims.adapterAbiVersion !== 2 ||
      claims.checkpointSchemaVersion !== 2 || !isDigest(claims.runtimeRevisionDigest) || !isDigest(claims.artifactDigest) ||
      typeof claims.keyId !== "string" || !keyIdPattern.test(claims.keyId)) rejected();
  return { schemaVersion: 1, celldCommit: profile.celldCommit, adapterAbiVersion: 2, checkpointSchemaVersion: 2,
    runtimeRevisionDigest: claims.runtimeRevisionDigest, artifactDigest: claims.artifactDigest, keyId: claims.keyId };
}

function rootsSnapshot(value: unknown, path: string): Map<string, Uint8Array> {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || value.length < 1 ||
      value.length > 64 || Reflect.ownKeys(value).length !== value.length + 1) rejected();
  const roots = new Map<string, Uint8Array>(), materials = new Set<string>();
  for (let index = 0; index < value.length; index++) {
    const property = Object.getOwnPropertyDescriptor(value, String(index));
    if (!property?.enumerable || !("value" in property)) rejected();
    const root = exactRecord(property.value, ["keyId", "publicKey"], [], path, "INVALID_CONFIGURATION");
    if (typeof root.keyId !== "string" || !keyIdPattern.test(root.keyId) || roots.has(root.keyId)) rejected();
    const key = ownedBytes(root.publicKey, 32, 32);
    // Match the Go dependency root policy using the pinned library's public
    // point operations. Signature verification still belongs to WebCrypto.
    const point = Point.fromBytes(key, false);
    const material = point.toHex();
    if (point.is0() || !point.isTorsionFree() || material !== Array.from(key,
      (byte) => byte.toString(16).padStart(2, "0")).join("") || materials.has(material)) rejected();
    materials.add(material);
    roots.set(root.keyId, key);
  }
  return roots;
}

/**
 * Verifies a signed runtime mapping document against a pinned claims digest
 * and a set of Ed25519 trust roots, and returns its claims. Everything mutable
 * is owned before the first asynchronous operation.
 */
export async function verifyRuntimeMapping<Commit extends string>(
  value: unknown,
  profile: RuntimeMappingProfile<Commit>,
): Promise<RuntimeMappingClaims<Commit>> {
  const config = exactRecord(value, ["document", "expectedMappingDigest", "trustRoots"], [], profile.path, "INVALID_CONFIGURATION");
  if (!isDigest(config.expectedMappingDigest)) rejected();
  const expected = config.expectedMappingDigest;
  const bytes = ownedBytes(config.document, 1, profile.options.maxBytes);
  const roots = rootsSnapshot(config.trustRoots, profile.path);
  const document = exactRecord(decodeCanonicalCbor(bytes, profile.options), ["claims", "algorithm", "signature"], [],
    profile.path, "INVALID_CONFIGURATION");
  if (document.algorithm !== "ed25519") rejected();
  const claims = claimsSnapshot(document.claims, profile), signature = ownedBytes(document.signature, 64, 64);
  const key = roots.get(claims.keyId);
  if (key === undefined) rejected();
  const digest = await digestBytes(encodeCanonicalCbor(["circulusd.hash", 1, profile.domain, 1, claims], profile.options));
  if (digest !== expected) rejected();
  const publicKey = await crypto.subtle.importKey("raw", Uint8Array.from(key), { name: "Ed25519" }, false, ["verify"]);
  if (!await crypto.subtle.verify({ name: "Ed25519" }, publicKey, Uint8Array.from(signature), new TextEncoder().encode(digest))) rejected();
  return Object.freeze(claims);
}

/** Checks that a runtime binding names exactly the mapped revision and artifact. */
export function assertMappedBinding(value: unknown, claims: RuntimeMappingClaims<string>, path: string): void {
  const binding = exactRecord(value, ["runtimeRevisionDigest", "artifactDigest"], [], path, "INVALID_CONFIGURATION");
  if (binding.runtimeRevisionDigest !== claims.runtimeRevisionDigest || binding.artifactDigest !== claims.artifactDigest) rejected();
}
