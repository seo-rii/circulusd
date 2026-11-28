package stateappclient

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/canonical"
)

// pinnedNFCRejectedText is text that the pinned canonical NFC rejects. The
// NFC entry is rewritten with U+034F by x/text NFC, and canonical encoding
// rejects it.
var pinnedNFCRejectedText = map[string]string{
	"decomposed":                    "é",
	"decomposed 31 combining marks": "a" + strings.Repeat("́", 31),
	"NFC 31 combining marks":        "á" + strings.Repeat("́", 30),
}

func TestRequestTextUsesPinnedNFCBeforeTransport(t *testing.T) {
	var generated atomic.Int64
	client, err := newWithSources(Config{
		Endpoint: "http://127.0.0.1:1", KeyID: testKeyID,
		RootKey:            bytes.Repeat([]byte{0x13}, 32),
		DispatchStartKeyID: testDispatchStartKeyID, DispatchStartRootKey: bytes.Repeat([]byte{0x33}, 32),
		Timeout: time.Second,
	}, clientSources{
		clock:        time.Now,
		newRequestID: func() (string, error) { generated.Add(1); return validID("req", 1), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	_, admission := admissionFixture(t)
	_, plan, _ := admissionPlanFixture(t)
	if _, err := client.AdmitSessionTurn(context.Background(), admission); errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("AdmitSessionTurn(fixture) error = %v, want a later failure", err)
	}
	for name, text := range pinnedNFCRejectedText {
		t.Run(name, func(t *testing.T) {
			claim := validClaimDispatchStartRequest()
			claim.CommandID = text
			if _, err := client.ClaimDispatchStart(context.Background(), claim); !errors.Is(err, ErrInvalidRequest) {
				t.Errorf("ClaimDispatchStart(command ID) error = %v, want ErrInvalidRequest", err)
			}
			claim = validClaimDispatchStartRequest()
			claim.DispatchPermitClaims.Operation = text
			if _, err := client.ClaimDispatchStart(context.Background(), claim); !errors.Is(err, ErrInvalidRequest) {
				t.Errorf("ClaimDispatchStart(operation) error = %v, want ErrInvalidRequest", err)
			}
			admit := admission
			admit.CommandID = text
			if _, err := client.AdmitSessionTurn(context.Background(), admit); !errors.Is(err, ErrInvalidRequest) {
				t.Errorf("AdmitSessionTurn(command ID) error = %v, want ErrInvalidRequest", err)
			}
			candidate := plan
			candidate.Input = canonical.Map{"messages": canonical.Array{canonical.Map{"role": "user", "content": text}}}
			if _, err := SnapshotAdmissionPlanningRequest(candidate); !errors.Is(err, ErrInvalidRequest) {
				t.Errorf("SnapshotAdmissionPlanningRequest(content) error = %v, want ErrInvalidRequest", err)
			}
		})
	}
	if generated.Load() != 0 {
		t.Fatalf("invalid requests generated %d request IDs", generated.Load())
	}
}
