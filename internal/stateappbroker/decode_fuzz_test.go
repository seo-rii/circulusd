package stateappbroker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/identity"
)

// FuzzReadTurn hands arbitrary canonical CBOR to the broker store as the
// authenticated read-turn result. Decoding the turn, its effect, permits and
// checkpoint must never panic, and an accepted snapshot must belong to the
// store's session.
func FuzzReadTurn(f *testing.F) {
	store, client, _ := makeStore(f)
	fixture := loadCodec(f).Checkpoints[1]
	active := inactive(store)
	active["turnId"], active["active"], active["leaseExpiresAt"] = sid(identity.Turn).String(), true, int64(1900000001000)
	active["fence"] = fenceValue(broker.Generations{TurnLease: 3, Authorization: 7})
	active["checkpoint"], active["checkpointDigest"] = decodeHex(f, fixture.ExternalHex), fixture.ChainDigest
	body, err := hex.DecodeString(fixture.PayloadHex)
	if err != nil {
		f.Fatal(err)
	}
	client.blobs[digestValue(broker.Digest(sha256.Sum256(body)))] = body
	for _, view := range []canonical.Map{inactive(store), active} {
		encoded, err := canonical.Encode(view, canonical.DefaultOptions())
		if err != nil {
			f.Fatal(err)
		}
		f.Add(encoded)
	}
	session := sid(identity.Session)
	f.Fuzz(func(t *testing.T, data []byte) {
		value, err := canonical.Decode(data, canonical.DefaultOptions())
		if err != nil {
			return
		}
		client.response = value
		snapshot, err := store.ReadTurn(context.Background(), session)
		if err == nil && snapshot.SessionID != session {
			t.Fatalf("accepted a turn of session %v: %x", snapshot.SessionID, data)
		}
	})
}
