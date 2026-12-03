package celldbridge

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/celld"
)

// FuzzResponseValues decodes arbitrary canonical CBOR as each value a native
// storage or probe response carries. The parsers must never panic, must fail only
// with the package's response or request errors, and must accept exactly one
// encoding of each value: re-encoding a parsed value gives the input bytes.
func FuzzResponseValues(f *testing.F) {
	ref := SnapshotRef{ObjectID: clientFixtureObject(), Exists: true, Revision: 3, StateDigest: celld.Digest(sha256.Sum256([]byte("state")))}
	absent := SnapshotRef{ObjectID: clientFixtureObject(), StateDigest: celld.Digest(sha256.Sum256(nil))}
	receipt := celld.StoredReceipt{CommandDigest: celld.Digest{1}, Response: []byte("response"),
		CapabilityClaims: []celld.RawCapabilityClaims{{Kind: "provider-result", Payload: []byte{1}}, {Kind: "dispatch", Payload: []byte{2, 3}}}}
	for _, value := range []func() (canonical.Map, error){
		func() (canonical.Map, error) { return refValue(ref) },
		func() (canonical.Map, error) { return refValue(absent) },
		func() (canonical.Map, error) {
			return tokenValue(celld.CommitToken{ObjectID: ref.ObjectID, Revision: 9})
		},
		func() (canonical.Map, error) { return receiptValue(receipt) },
		func() (canonical.Map, error) { return receiptValue(celld.StoredReceipt{}) },
	} {
		seed, err := value()
		if err != nil {
			f.Fatal(err)
		}
		encoded, err := canonical.Encode(seed, wireOptions(MaximumTransactionBytes))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(encoded)
	}
	f.Add([]byte{0xa0})
	f.Add([]byte{0xf6})
	f.Fuzz(func(t *testing.T, data []byte) {
		value, err := canonical.Decode(data, wireOptions(1<<20))
		if err != nil {
			return
		}
		expected := func(err error) {
			if !errors.Is(err, ErrInvalidResponse) && !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("unexpected error class %v for %x", err, data)
			}
		}
		roundTrip := func(name string, encode func() (canonical.Map, error)) {
			again, err := encode()
			if err != nil {
				t.Fatalf("%s parsed but does not re-encode (%v): %x", name, err, data)
			}
			encoded, err := canonical.Encode(again, wireOptions(1<<20))
			if err != nil || !bytes.Equal(encoded, data) {
				t.Fatalf("%s has a second encoding: %x re-encodes to %x", name, data, encoded)
			}
		}
		if parsed, err := refFromValue(value); err != nil {
			expected(err)
		} else {
			roundTrip("snapshot reference", func() (canonical.Map, error) { return refValue(parsed) })
		}
		if parsed, err := tokenFromValue(value); err != nil {
			expected(err)
		} else {
			roundTrip("commit token", func() (canonical.Map, error) { return tokenValue(parsed) })
		}
		if parsed, err := receiptFromValue(value); err != nil {
			expected(err)
		} else {
			roundTrip("receipt", func() (canonical.Map, error) { return receiptValue(parsed) })
		}
		// proofFromValue parses; the signature is verified by its caller.
		nonce := bytes.Repeat([]byte{7}, 32)
		if parsed, err := proofFromValue(value, nonce); err != nil {
			expected(err)
		} else {
			roundTrip("production proof", func() (canonical.Map, error) { return proofValue(parsed, nonce) })
		}
	})
}
