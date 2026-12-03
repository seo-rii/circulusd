// Package engineexecution verifies the signed execution runtime mapping,
// which binds a Pi artifact digest to one runtime revision digest. It is the
// Go counterpart of workers/pi-runtime/src/execution-runtime-mapping.ts, and
// both sides are checked against
// packages/protocol-types/fixtures/pi-execution-runtime-mapping-v1alpha1.json.
//
// The document format is shared with the genesis mapping (package
// runtimemapping); this package signs and verifies it in the
// RuntimeMappingDomain domain. VerifySignedRuntimeMapping requires the claims
// digest to equal one pinned by the caller and the signing key to be one of
// the independently provisioned trust roots. A verified mapping does not by
// itself grant production authority.
//
// No production code imports this package yet.
package engineexecution

import (
	"errors"

	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/runtimemapping"
)

const (
	RuntimeMappingDomain               = "circulusd.pi.execution-runtime-mapping"
	RuntimeMappingCelldCommit          = runtimemapping.CelldCommit
	MaximumRuntimeMappingDocumentBytes = runtimemapping.MaximumDocumentBytes
	maximumRuntimeMappingTrustRoots    = runtimemapping.MaximumTrustRoots
)

var (
	ErrInvalidConfig   = errors.New("engine execution runtime mapping: invalid configuration")
	ErrInvalidResponse = errors.New("engine execution runtime mapping: invalid response")
)

// RuntimeMappingClaims binds the immutable Pi artifact identity to one exact
// runtime revision. This document does not qualify a native runtime, grant
// production authority, or replace an independent live dependency proof.
type RuntimeMappingClaims runtimemapping.Claims

// RuntimeMappingTrustRoot must be provisioned independently of the document.
// Verification snapshots its public key and never retains caller-owned bytes.
type RuntimeMappingTrustRoot runtimemapping.TrustRoot

// RuntimeMappingBinding is a verified immutable mapping. Its zero value is
// unverified. The signing digest must also have been pinned independently by
// the caller; a trusted signer alone cannot select a different mapping.
type RuntimeMappingBinding struct {
	binding runtimemapping.Binding
}

func (binding RuntimeMappingBinding) Claims() RuntimeMappingClaims {
	return RuntimeMappingClaims(binding.binding.Claims())
}

func (binding RuntimeMappingBinding) MappingDigest() string {
	return binding.binding.Digest()
}

// MappingDomain exposes this binding's independently verified purpose. A
// genesis mapping does not grant execution artifact authority.
func (binding RuntimeMappingBinding) MappingDomain() string {
	return binding.binding.Domain()
}

func runtimeMappingOptions() canonical.Options {
	return runtimemapping.Options()
}

func runtimeMappingClaimsValue(claims RuntimeMappingClaims) (canonical.Map, error) {
	value, err := runtimemapping.ClaimsValue(runtimemapping.Claims(claims))
	return value, runtimeMappingError(err)
}

// RuntimeMappingSigningDigest prepares the digest for an independent offline
// Ed25519 signer. The signer signs the ASCII bytes of this 71-byte sha256 digest,
// rather than raw CBOR or a hex-decoded digest. No private key is accepted here.
func RuntimeMappingSigningDigest(claims RuntimeMappingClaims) (string, error) {
	digest, err := runtimemapping.SigningDigest(RuntimeMappingDomain, runtimemapping.Claims(claims))
	return digest, runtimeMappingError(err)
}

// EncodeSignedRuntimeMapping packages a signature produced by an independent
// offline signer. Packaging does not verify that signature or confer authority.
func EncodeSignedRuntimeMapping(claims RuntimeMappingClaims, signature []byte) ([]byte, error) {
	encoded, err := runtimemapping.EncodeSigned(runtimemapping.Claims(claims), signature)
	return encoded, runtimeMappingError(err)
}

// VerifySignedRuntimeMapping verifies a bounded canonical document against a
// pinned claims digest and independently provisioned signing roots. There is no
// expiry: immutable mappings must remain usable for existing-session replay.
// Native eligibility and current artifact bytes require separate verification.
func VerifySignedRuntimeMapping(document []byte, expectedMappingDigest string, roots []RuntimeMappingTrustRoot) (RuntimeMappingBinding, error) {
	shared := make([]runtimemapping.TrustRoot, len(roots))
	for index, root := range roots {
		shared[index] = runtimemapping.TrustRoot(root)
	}
	binding, err := runtimemapping.Verify(RuntimeMappingDomain, document, expectedMappingDigest, shared)
	if err != nil {
		return RuntimeMappingBinding{}, runtimeMappingError(err)
	}
	return RuntimeMappingBinding{binding: binding}, nil
}

// runtimeMappingError returns this package's sentinel for a shared one.
func runtimeMappingError(err error) error {
	switch err {
	case nil:
		return nil
	case runtimemapping.ErrInvalidConfig:
		return ErrInvalidConfig
	default:
		return ErrInvalidResponse
	}
}
