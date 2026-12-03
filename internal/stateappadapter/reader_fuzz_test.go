package stateappadapter

import (
	"context"
	"errors"
	"testing"

	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/platformapi"
	"github.com/hancomac/circulusd/internal/stateappclient"
)

// FuzzReadSessionEventPage hands arbitrary canonical CBOR to the reader as an
// authenticated state-app result. The reader must never panic, must refuse
// anything malformed only as ErrRepositoryFailure, and must never return a
// page for another session or with more events than requested.
func FuzzReadSessionEventPage(f *testing.F) {
	sessionID, turnID := validTestID("sess", 1), validTestID("turn", 1)
	effectID, invocationID := validTestID("effect", 1), validTestID("inv", 1)
	snapshot := canonical.Map{"sessionId": sessionID, "activeTurnId": turnID, "turnStatus": "active", "lastEventSequence": int64(3)}
	for _, events := range []canonical.Array{
		{},
		{canonical.Map{"sequence": int64(1), "type": "turn.accepted", "turnId": turnID, "turnSequence": int64(0), "status": "queued"}},
		{canonical.Map{"sequence": int64(2), "type": "tool.externally_committed", "turnId": turnID, "turnSequence": int64(0), "effectId": effectID, "invocationId": invocationID, "service": "external-tool", "operation": "send", "externalCommitId": "commit", "resultRef": "result"}},
		{canonical.Map{"sequence": int64(3), "type": "model.settled", "turnId": turnID, "turnSequence": int64(1), "effectId": effectID, "invocationId": invocationID, "service": "model", "operation": "complete", "settlementKind": "success"}},
		{canonical.Map{"sequence": int64(3), "type": "turn.needs_confirmation", "turnId": turnID, "turnSequence": int64(1), "effectId": effectID, "invocationId": invocationID, "service": "mcp", "operation": "confirm"}},
	} {
		encoded, err := canonical.Encode(canonical.Map{"snapshot": snapshot, "events": events}, canonical.DefaultOptions())
		if err != nil {
			f.Fatal(err)
		}
		f.Add(encoded)
	}
	const limit = 4
	f.Fuzz(func(t *testing.T, data []byte) {
		value, err := canonical.Decode(data, canonical.DefaultOptions())
		if err != nil {
			return
		}
		client := &recordingClient{read: func(context.Context, stateappclient.Request) (canonical.Value, error) { return value, nil }}
		page, err := mustCandidateReader(t, client).ReadSessionEventPage(context.Background(), platformapi.AuthorizedSessionEventPageRequest{
			Authorization: validTestPermit(validTestID("tenant", 1), validTestID("subject", 1), sessionID, 7),
			SessionID:     sessionID, AfterSequence: 0, Limit: limit,
		})
		if err != nil {
			if !errors.Is(err, platformapi.ErrRepositoryFailure) {
				t.Fatalf("ReadSessionEventPage() error = %v for %x", err, data)
			}
			return
		}
		if page.Snapshot.SessionID != sessionID || len(page.Events) > limit {
			t.Fatalf("accepted a page for %q with %d events: %x", page.Snapshot.SessionID, len(page.Events), data)
		}
	})
}
