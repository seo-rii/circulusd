package celld

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
)

// FuzzPermitOpen checks the permit body parser behind the MAC. Each input is a
// body sealed with the codec's secret, as a holder of the secret could produce:
// Open must never panic, and a body it accepts must be exactly what Seal
// produces for the opened binding and claims, so a permit has one encoding.
func FuzzPermitOpen(f *testing.F) {
	codec, err := NewPermitCodec(bytes.Repeat([]byte{0xa5}, 32))
	if err != nil {
		f.Fatal(err)
	}
	binding := PermitBinding{ObjectID: "session-fuzz", CommandID: "command-fuzz", CommandDigest: Digest{1, 2, 3}, ClaimIndex: 7}
	valid, err := codec.Seal(context.Background(), binding, RawCapabilityClaims{Kind: "dispatch", Payload: []byte("claims")})
	if err != nil {
		f.Fatal(err)
	}
	body := valid.token[:len(valid.token)-permitMACSize]
	f.Add(body)
	f.Add(body[:len(body)-1])
	f.Add(append(bytes.Clone(body), 0))
	f.Add([]byte{permitFormatVersion})
	f.Add([]byte{permitFormatVersion, 0xff, 0xff})
	long := bytes.Clone(body)
	binary.BigEndian.PutUint32(long[len(long)-len("claims")-4:], 1<<31)
	f.Add(long)
	f.Fuzz(func(t *testing.T, body []byte) {
		mac := hmac.New(sha256.New, codec.secret)
		mac.Write([]byte(permitMACDomain))
		mac.Write(body)
		token := append(bytes.Clone(body), mac.Sum(nil)...)
		permit, err := ParseSealedPermit(token)
		if err != nil {
			return
		}
		claims, err := codec.Open(permit, binding)
		if err != nil {
			if !errors.Is(err, ErrInvalidPermit) {
				t.Fatalf("Open() error = %v, want %v", err, ErrInvalidPermit)
			}
			return
		}
		resealed, err := codec.Seal(context.Background(), binding, claims)
		if err != nil || !bytes.Equal(resealed.token, token) {
			t.Fatalf("opened permit does not reseal to the same bytes (%v): %x", err, body)
		}
	})
}
