package pijson

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/hancomac/circulusd/internal/canonical"
)

func fuzzOptions() canonical.Options {
	return canonical.Options{MaxBytes: 1 << 16, MaxDepth: 32, MaxItems: 4096}
}

// FuzzEncodeValueRoundTrip encodes JSON documents as tool arguments. Whatever
// EncodeValue accepts must survive the canonical wire and DecodeValue, and
// encoding the decoded value again must give the same canonical bytes.
func FuzzEncodeValueRoundTrip(f *testing.F) {
	for _, seed := range []string{
		`null`, `true`, `0`, `-0`, `1.5`, `-1e-7`, `1e21`, `9007199254740991`, `9007199254740992`, `0.1`,
		`"é"`, `{"a":[1,2.5,{"b":null}],"c":"x"}`, `{"$pi.number.v1":"1.5"}`, `[1e308,-1e308,5e-324]`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var document any
		if json.Unmarshal(data, &document) != nil {
			return
		}
		options := fuzzOptions()
		encoded, err := EncodeValue(document, options)
		if err != nil {
			if !errors.Is(err, ErrInvalidValue) {
				t.Fatalf("EncodeValue error %v for %q", err, data)
			}
			return
		}
		wire, err := canonical.Encode(encoded, options)
		if err != nil {
			return // the caller applies the exact byte limit
		}
		received, err := canonical.Decode(wire, options)
		if err != nil {
			t.Fatalf("canonical bytes of %q do not decode: %v", data, err)
		}
		decoded, err := DecodeValue(received, options)
		if err != nil {
			t.Fatalf("DecodeValue rejected the encoding of %q: %v", data, err)
		}
		again, err := EncodeValue(decoded, options)
		if err != nil {
			t.Fatalf("decoded %q does not encode again: %v", data, err)
		}
		rewired, err := canonical.Encode(again, options)
		if err != nil || !bytes.Equal(rewired, wire) {
			t.Fatalf("%q does not round-trip: %x then %x (%v)", data, wire, rewired, err)
		}
	})
}

// FuzzDecodeValue decodes arbitrary canonical CBOR as tool arguments. It must
// never panic, fail only with ErrInvalidValue, and accept one encoding per
// value: encoding a decoded value gives the input bytes.
func FuzzDecodeValue(f *testing.F) {
	options := fuzzOptions()
	for _, seed := range []canonical.Value{
		nil, true, int64(-3), "text", canonical.Array{int64(1), canonical.Map{NumberWrapperKey: "1.5"}},
		canonical.Map{NumberWrapperKey: "1e+21"}, canonical.Map{NumberWrapperKey: "2"}, canonical.Map{"a": canonical.Bytes{1}},
	} {
		encoded, err := canonical.Encode(seed, options)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(encoded)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		value, err := canonical.Decode(data, options)
		if err != nil {
			return
		}
		decoded, err := DecodeValue(value, options)
		if err != nil {
			if !errors.Is(err, ErrInvalidValue) {
				t.Fatalf("DecodeValue error %v for %x", err, data)
			}
			return
		}
		again, err := EncodeValue(decoded, options)
		if err != nil {
			t.Fatalf("decoded %x does not encode again: %v", data, err)
		}
		encoded, err := canonical.Encode(again, options)
		if err != nil || !bytes.Equal(encoded, data) {
			t.Fatalf("%x has a second encoding %x (%v)", data, encoded, err)
		}
	})
}
