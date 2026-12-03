import type { Digest } from "@circulusd/protocol-types";

import { CELLD_EXECUTION_COMMIT, type PiExecutionRuntimeVerifier } from "./celld-execution.ts";
import { PiRuntimeError } from "./errors.ts";
import { assertMappedBinding, verifyRuntimeMapping, type RuntimeMappingClaims, type RuntimeMappingProfile } from "./runtime-mapping.ts";

export const EXECUTION_MAPPING_DOMAIN = "circulusd.pi.execution-runtime-mapping";
export const EXECUTION_MAPPING_MAXIMUM_BYTES = 4096;
export const EXECUTION_MAPPING_OPTIONS = Object.freeze({ maxBytes: EXECUTION_MAPPING_MAXIMUM_BYTES, maxDepth: 16, maxItems: 64 });
const verifierSeal = Symbol("verified Pi execution runtime mapping");
const profile: RuntimeMappingProfile<typeof CELLD_EXECUTION_COMMIT> = Object.freeze({
  path: "execution.runtimeMapping", domain: EXECUTION_MAPPING_DOMAIN, celldCommit: CELLD_EXECUTION_COMMIT, options: EXECUTION_MAPPING_OPTIONS,
});
type MappingClaims = RuntimeMappingClaims<typeof CELLD_EXECUTION_COMMIT>;
export interface PiExecutionMappingTrustRoot {
  readonly keyId: string;
  readonly publicKey: Uint8Array;
}
export interface SignedPiExecutionRuntimeVerifierConfig {
  readonly document: Uint8Array;
  // Pin the domain-separated claims digest, independently of the document and
  // the signature. A valid signer alone cannot repoint the selected revision.
  readonly expectedMappingDigest: Digest;
  readonly trustRoots: readonly PiExecutionMappingTrustRoot[];
}
function invalid(): never {
  throw new PiRuntimeError("INVALID_CONFIGURATION", "Pi execution runtime mapping is invalid or untrusted");
}

// The signed document authorizes exactly one immutable revision/artifact pair.
// It contains no expiry or live native claim; revocation/replacement requires a
// newly trusted composition. Original Session replay must retain its mapping.
export class SignedPiExecutionRuntimeVerifier implements PiExecutionRuntimeVerifier {
  readonly #claims: MappingClaims;

  private constructor(seal: typeof verifierSeal, claims: MappingClaims) {
    if (seal !== verifierSeal) invalid();
    this.#claims = Object.freeze(claims);
    Object.freeze(this);
  }
  static async create(value: SignedPiExecutionRuntimeVerifierConfig): Promise<SignedPiExecutionRuntimeVerifier> {
    try {
      return new SignedPiExecutionRuntimeVerifier(verifierSeal, await verifyRuntimeMapping(value, profile));
    } catch { return invalid(); }
  }
  async verify(value: { readonly runtimeRevisionDigest: Digest; readonly artifactDigest: Digest }):
    Promise<{ readonly runtimeRevisionDigest: Digest; readonly artifactDigest: Digest; readonly mappingDomain: typeof EXECUTION_MAPPING_DOMAIN }> {
    try {
      assertMappedBinding(value, this.#claims, profile.path);
      return { runtimeRevisionDigest: this.#claims.runtimeRevisionDigest, artifactDigest: this.#claims.artifactDigest,
        mappingDomain: EXECUTION_MAPPING_DOMAIN };
    } catch { return invalid(); }
  }
}
