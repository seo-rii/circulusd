import type { Digest } from "@circulusd/protocol-types";

import { CELLD_GENESIS_COMMIT, type PiGenesisRuntimeVerifier } from "./celld-genesis.ts";
import { PiRuntimeError } from "./errors.ts";
import { assertMappedBinding, verifyRuntimeMapping, type RuntimeMappingClaims, type RuntimeMappingProfile } from "./runtime-mapping.ts";

export const GENESIS_MAPPING_DOMAIN = "circulusd.pi.genesis-runtime-mapping";
export const GENESIS_MAPPING_MAXIMUM_BYTES = 4096;
export const GENESIS_MAPPING_OPTIONS = Object.freeze({ maxBytes: GENESIS_MAPPING_MAXIMUM_BYTES, maxDepth: 16, maxItems: 64 });
const verifierSeal = Symbol("verified Pi genesis runtime mapping");
const profile: RuntimeMappingProfile<typeof CELLD_GENESIS_COMMIT> = Object.freeze({
  path: "genesis.runtimeMapping", domain: GENESIS_MAPPING_DOMAIN, celldCommit: CELLD_GENESIS_COMMIT, options: GENESIS_MAPPING_OPTIONS,
});
type MappingClaims = RuntimeMappingClaims<typeof CELLD_GENESIS_COMMIT>;
export interface PiGenesisMappingTrustRoot {
  readonly keyId: string;
  readonly publicKey: Uint8Array;
}
export interface SignedPiGenesisRuntimeVerifierConfig {
  readonly document: Uint8Array;
  // Pin the domain-separated claims digest, independently of the document and
  // the signature. A valid signer alone cannot repoint the selected revision.
  readonly expectedMappingDigest: Digest;
  readonly trustRoots: readonly PiGenesisMappingTrustRoot[];
}
function invalid(): never {
  throw new PiRuntimeError("INVALID_CONFIGURATION", "Pi genesis runtime mapping is invalid or untrusted");
}

// The signed document authorizes exactly one immutable revision/artifact pair.
// It contains no expiry or live native claim; revocation/replacement requires a
// newly trusted composition. Original Session replay must retain its mapping.
export class SignedPiGenesisRuntimeVerifier implements PiGenesisRuntimeVerifier {
  readonly #claims: MappingClaims;

  private constructor(seal: typeof verifierSeal, claims: MappingClaims) {
    if (seal !== verifierSeal) invalid();
    this.#claims = Object.freeze(claims);
    Object.freeze(this);
  }
  static async create(value: SignedPiGenesisRuntimeVerifierConfig): Promise<SignedPiGenesisRuntimeVerifier> {
    try {
      return new SignedPiGenesisRuntimeVerifier(verifierSeal, await verifyRuntimeMapping(value, profile));
    } catch { return invalid(); }
  }
  async verify(value: { readonly runtimeRevisionDigest: Digest; readonly artifactDigest: Digest }):
    Promise<{ readonly runtimeRevisionDigest: Digest; readonly artifactDigest: Digest }> {
    try {
      assertMappedBinding(value, this.#claims, profile.path);
      return { runtimeRevisionDigest: this.#claims.runtimeRevisionDigest, artifactDigest: this.#claims.artifactDigest };
    } catch { return invalid(); }
  }
}
