package modelgateway

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// The native admission state and the policy digest are encoded by reflection
// over Go types, by field name and with an exact field count. Adding, renaming
// or removing a field of any type they reach therefore changes stored bytes or
// the digest of an unchanged configuration. This fixture was written by a
// released build; a failure here means deployed state stops decoding or is
// rejected as a policy change, and needs a versioned decode path instead.

const goldenNativeModelPolicyDigest = "84679fc6272788c852a438879eb0aca99890d0071937cb5cbef2da1767bd6246"

func TestNativeModelPolicyDigestOfFixedConfigurationIsStable(t *testing.T) {
	factory, _, _, _ := nativeModelSetup(t)
	if hex.EncodeToString(factory.policyDigest[:]) != goldenNativeModelPolicyDigest {
		t.Fatalf("policy digest of an unchanged configuration changed: %x", factory.policyDigest)
	}
}

func TestNativeModelStoredV3StateStillDecodes(t *testing.T) {
	text, err := os.ReadFile("testdata/native-model-admission-v3.hex")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := hex.DecodeString(strings.Join(strings.Fields(string(text)), ""))
	if err != nil {
		t.Fatal(err)
	}
	const wantSHA256 = "cc4da763a89af45b7b8ade9041917d83869fe26db2d1b29ff756c814771ed7f8"
	if digest := sha256.Sum256(encoded); hex.EncodeToString(digest[:]) != wantSHA256 {
		t.Fatalf("fixture was edited: sha256=%x", digest)
	}
	// The fixture binds this exact policy, so it also pins the digest above.
	factory, _, _, reference := nativeModelSetup(t)
	state, err := factory.decodeState(encoded)
	if err != nil {
		t.Fatalf("a stored v3 state no longer decodes: %v", err)
	}
	if len(state.Fences) != 1 || len(state.Grants) != 1 || len(state.Reservations) != 1 || len(state.Projections) != 1 || len(state.FenceWrittenAt) != 1 {
		t.Fatalf("stored v3 state decoded differently: fences=%d grants=%d reservations=%d projections=%d written=%d",
			len(state.Fences), len(state.Grants), len(state.Reservations), len(state.Projections), len(state.FenceWrittenAt))
	}
	// One 11+17 token reservation that its Session released before dispatch.
	key := reference.scope.InvocationID.String()
	reservation, projection := state.Reservations[key], state.Projections[key]
	if reservation.Request.ContextTokens != 11 || reservation.Request.OutputTokens != 17 || reservation.Permit != nativeQuotaPermit(reservation.Request) ||
		quotaRequestScope(reservation.Request) != reference.scope || state.Fences[nativeFenceKey(reference.scope)] != reference.scope {
		t.Fatalf("stored reservation decoded differently: %+v", reservation.Request)
	}
	if projection.Receipt.Disposition != QuotaDispositionRelease || !projection.Found || projection.Receipt.SessionEventSequence != 11 ||
		projection.Receipt.Reservation != reservation.Permit || nativeReservationCharge(state, reservation) != 0 {
		t.Fatalf("stored projection decoded differently: %+v", projection.Receipt)
	}
}
