// Package runtimemapping implements the signed Pi runtime mapping document
// shared by the genesis and execution mappings. Each mapping purpose has its
// own signing domain; a document signed for one domain never verifies in
// another. Packages enginegenesis and engineexecution expose this format under
// their own domain, types and errors.
//
// The signed document is canonical CBOR (package canonical). Its Ed25519
// signature covers the ASCII text of the claims' structured digest in the
// purpose's domain. Verify requires that digest to equal one pinned by the
// caller and the signing key to be one of the independently provisioned trust
// roots. A verified mapping does not by itself grant production authority.
package runtimemapping

import (
	"crypto/ed25519"
	"errors"
	"regexp"

	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/ed25519key"
)

const (
	CelldCommit          = "89e4ffc53a14ecb496d2ca5014ff9d19b0061ad9"
	MaximumDocumentBytes = 4096
	MaximumTrustRoots    = 64
)

var (
	ErrInvalidConfig   = errors.New("runtime mapping: invalid configuration")
	ErrInvalidResponse = errors.New("runtime mapping: invalid response")
	digestPattern      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	keyPattern         = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// Claims binds the immutable Pi artifact identity to one exact runtime
// revision. This document does not qualify a native runtime, grant production
// authority, or replace an independent live dependency proof.
type Claims struct {
	SchemaVersion           uint32 `json:"schemaVersion"`
	CelldCommit             string `json:"celldCommit"`
	AdapterABIVersion       uint32 `json:"adapterAbiVersion"`
	CheckpointSchemaVersion uint32 `json:"checkpointSchemaVersion"`
	RuntimeRevisionDigest   string `json:"runtimeRevisionDigest"`
	ArtifactDigest          string `json:"artifactDigest"`
	KeyID                   string `json:"keyId"`
}

// TrustRoot must be provisioned independently of the document. Verification
// snapshots its public key and never retains caller-owned bytes.
type TrustRoot struct {
	KeyID     string
	PublicKey ed25519.PublicKey
}

// Binding is a verified immutable mapping. Its zero value is unverified. The
// signing digest must also have been pinned independently by the caller; a
// trusted signer alone cannot select a different mapping.
type Binding struct {
	claims   Claims
	digest   string
	domain   string
	verified bool
}

func (binding Binding) Claims() Claims {
	if !binding.verified {
		return Claims{}
	}
	return binding.claims
}

func (binding Binding) Digest() string {
	if !binding.verified {
		return ""
	}
	return binding.digest
}

// Domain is the signing domain the mapping was verified in.
func (binding Binding) Domain() string {
	if !binding.verified {
		return ""
	}
	return binding.domain
}

// Options bounds the canonical encoding of a mapping document.
func Options() canonical.Options {
	return canonical.Options{MaxBytes: MaximumDocumentBytes, MaxDepth: 16, MaxItems: 64}
}

// ClaimsValue is the canonical value of valid claims.
func ClaimsValue(claims Claims) (canonical.Map, error) {
	if claims.SchemaVersion != 1 || claims.CelldCommit != CelldCommit ||
		claims.AdapterABIVersion != 2 || claims.CheckpointSchemaVersion != 2 ||
		!digestPattern.MatchString(claims.RuntimeRevisionDigest) ||
		!digestPattern.MatchString(claims.ArtifactDigest) || !keyPattern.MatchString(claims.KeyID) {
		return nil, ErrInvalidConfig
	}
	return canonical.Map{
		"schemaVersion": int64(claims.SchemaVersion), "celldCommit": claims.CelldCommit,
		"adapterAbiVersion":       int64(claims.AdapterABIVersion),
		"checkpointSchemaVersion": int64(claims.CheckpointSchemaVersion),
		"runtimeRevisionDigest":   claims.RuntimeRevisionDigest,
		"artifactDigest":          claims.ArtifactDigest, "keyId": claims.KeyID,
	}, nil
}

// SigningDigest prepares the digest for an independent offline Ed25519
// signer. The signer signs the ASCII bytes of this 71-byte sha256 digest,
// rather than raw CBOR or a hex-decoded digest. No private key is accepted here.
func SigningDigest(domain string, claims Claims) (string, error) {
	value, err := ClaimsValue(claims)
	if err != nil {
		return "", ErrInvalidConfig
	}
	if _, err := canonical.Encode(value, Options()); err != nil {
		return "", ErrInvalidConfig
	}
	digest, err := canonical.StructuredDigest(domain, 1, value)
	if err != nil {
		return "", ErrInvalidConfig
	}
	return digest, nil
}

// EncodeSigned packages a signature produced by an independent offline signer.
// Packaging does not verify that signature or confer authority.
func EncodeSigned(claims Claims, signature []byte) ([]byte, error) {
	value, err := ClaimsValue(claims)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, ErrInvalidConfig
	}
	encoded, err := canonical.Encode(canonical.Map{
		"claims": value, "algorithm": "ed25519",
		"signature": canonical.Bytes(append([]byte(nil), signature...)),
	}, Options())
	if err != nil {
		return nil, ErrInvalidConfig
	}
	return encoded, nil
}

// Verify verifies a bounded canonical document in domain against a pinned
// claims digest and independently provisioned signing roots. There is no
// expiry: immutable mappings must remain usable for existing-session replay.
// Native eligibility and current artifact bytes require separate verification.
func Verify(domain string, document []byte, expectedMappingDigest string, roots []TrustRoot) (Binding, error) {
	if !digestPattern.MatchString(expectedMappingDigest) || len(roots) < 1 || len(roots) > MaximumTrustRoots {
		return Binding{}, ErrInvalidConfig
	}
	trusted := make(map[string]ed25519.PublicKey, len(roots))
	materials := make(map[[ed25519.PublicKeySize]byte]struct{}, len(roots))
	for _, root := range roots {
		material, valid := publicKey(root.PublicKey)
		if !keyPattern.MatchString(root.KeyID) || !valid {
			return Binding{}, ErrInvalidConfig
		}
		if _, duplicate := trusted[root.KeyID]; duplicate {
			return Binding{}, ErrInvalidConfig
		}
		if _, duplicate := materials[material]; duplicate {
			return Binding{}, ErrInvalidConfig
		}
		materials[material] = struct{}{}
		trusted[root.KeyID] = append(ed25519.PublicKey(nil), material[:]...)
	}
	decoded, err := canonical.Decode(document, Options())
	if err != nil {
		return Binding{}, ErrInvalidResponse
	}
	value, ok := decoded.(canonical.Map)
	if !ok || len(value) != 3 || value["algorithm"] != "ed25519" {
		return Binding{}, ErrInvalidResponse
	}
	claimsValue, ok := value["claims"].(canonical.Map)
	if !ok || len(claimsValue) != 7 {
		return Binding{}, ErrInvalidResponse
	}
	if claimsValue["schemaVersion"] != int64(1) || claimsValue["celldCommit"] != CelldCommit ||
		claimsValue["adapterAbiVersion"] != int64(2) || claimsValue["checkpointSchemaVersion"] != int64(2) {
		return Binding{}, ErrInvalidResponse
	}
	claims := Claims{SchemaVersion: 1, CelldCommit: CelldCommit, AdapterABIVersion: 2, CheckpointSchemaVersion: 2}
	claims.RuntimeRevisionDigest, _ = claimsValue["runtimeRevisionDigest"].(string)
	claims.ArtifactDigest, _ = claimsValue["artifactDigest"].(string)
	claims.KeyID, _ = claimsValue["keyId"].(string)
	digest, err := SigningDigest(domain, claims)
	if err != nil || digest != expectedMappingDigest {
		return Binding{}, ErrInvalidResponse
	}
	signature, ok := value["signature"].(canonical.Bytes)
	key, trustedKey := trusted[claims.KeyID]
	if !ok || len(signature) != ed25519.SignatureSize || !trustedKey || !ed25519.Verify(key, []byte(digest), signature) {
		return Binding{}, ErrInvalidResponse
	}
	return Binding{claims: claims, digest: digest, domain: domain, verified: true}, nil
}

// A non-identity canonical prime-order key prevents alternate point encodings
// and small-order or mixed-order roots from becoming signing authorities.
func publicKey(key ed25519.PublicKey) ([ed25519.PublicKeySize]byte, bool) {
	var material [ed25519.PublicKeySize]byte
	if !ed25519key.IsCanonicalPrimeOrder(key) {
		return material, false
	}
	copy(material[:], key)
	return material, true
}
