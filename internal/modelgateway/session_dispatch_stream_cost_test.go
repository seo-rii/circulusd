package modelgateway

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/effectledger"
)

// largePromptFixture admits a request whose prompt is promptBytes long and
// allows a stream of up to deltas one-byte deltas.
func largePromptFixture(t *testing.T, promptBytes, deltas int) *fixture {
	t.Helper()
	model := newFixture(t)
	model.bounds.MaxMessageBytes = uint64(promptBytes)
	model.bounds.MaxInputBytes = uint64(2 * promptBytes)
	model.bounds.MaxEvents = uint32(deltas + 8)
	model.bounds.MaxStreamBytes = uint64(deltas)
	model.request.Messages[1].Content = strings.Repeat("p", promptBytes)
	digest, err := ModelRequestDigest(model.request)
	if err != nil {
		t.Fatal(err)
	}
	model.requestDigest = digest
	return model
}

// The work per streamed event must not grow with the request: a long answer
// to a long prompt used to copy, validate and re-digest the whole request for
// every delta.
func TestSessionDispatchStreamEventsDoNotCopyTheRequest(t *testing.T) {
	const promptBytes, deltas = 48 << 10, 400
	events := make([]ProviderEvent, 0, deltas+1)
	for range deltas {
		events = append(events, ProviderEvent{Kind: ProviderEventDelta, Delta: "x"})
	}
	events = append(events, completedSessionProviderEvent())
	test := newSessionDispatchTestFor(t, largePromptFixture(t, promptBytes, deltas), &scriptedSessionProviderStream{events: events}, nil, true)
	digest, err := test.starter.Prepare(context.Background(), test.dispatch, test.transition)
	if err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	consumer, _ := test.consumer(t, digest)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	execution, err := consumer.StartExactAttempt(context.Background(), test.startRequest(digest))
	runtime.ReadMemStats(&after)
	if err != nil || execution.Outcome != broker.DispatchStartOutcomeStarted {
		t.Fatalf("StartExactAttempt() = %#v, %v", execution, err)
	}
	facts, err := test.ledger.Inspect(context.Background(), sessionLookup(test.dispatch))
	if err != nil || facts.Terminal.Status != effectledger.TerminalCommitted {
		t.Fatalf("terminal facts = %#v, %v", facts, err)
	}
	result, err := DecodeSessionDispatchResult(facts.Terminal.Result)
	if err != nil || result.State != StateCompleted || result.EventCount != uint32(deltas+3) || result.StreamBytes != deltas {
		t.Fatalf("result = %+v, %v", result, err)
	}
	// A fixed number of request copies is expected (admission, the command,
	// the first transition); one or more per delta is not.
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 64*promptBytes {
		t.Fatalf("streaming %d deltas allocated %d bytes for a %d byte prompt", deltas, allocated, promptBytes)
	}
}

// applyChained must agree with Apply on every event a stream can produce, and
// every effect it returns must still pass the validation it skips.
func TestApplyChainedMatchesApply(t *testing.T) {
	model := largePromptFixture(t, 64, 32)
	gateway := model.gateway(t)
	effect := model.admit(t, gateway)
	effect = apply(t, gateway, effect, Event{ExpectedRevision: effect.Revision, Kind: EventBeginDispatch}).Effect
	effect = apply(t, gateway, effect, Event{ExpectedRevision: effect.Revision, Kind: EventProviderAccepted, ProviderRequestID: "provider-request-1"}).Effect
	completed := func() Event {
		return Event{Kind: EventResponseCompleted, Response: &ModelResponse{Text: "done", FinishReason: FinishReasonStop, Usage: Usage{InputTokens: 11, OutputTokens: 3}}}
	}
	sequences := map[string][]Event{
		"deltas then completed": {{Kind: EventDelta, Delta: "a"}, {Kind: EventDelta, Delta: "b"}, completed()},
		"completed":             {completed()},
		"delta then unknown":    {{Kind: EventDelta, Delta: "a"}, {Kind: EventDispatchFailed, Failure: FailureAfterPartial, Reason: "lost"}},
		"rejected":              {{Kind: EventDispatchFailed, Failure: FailureProviderRejected, Reason: "rejected"}},
		"transport unknown":     {{Kind: EventDispatchFailed, Failure: FailureTransportUnknown, Reason: "lost"}},
		"invalid after partial": {{Kind: EventDelta, Delta: "a"}, {Kind: EventDispatchFailed, Failure: FailureProviderRejected, Reason: "rejected"}},
		"oversized delta":       {{Kind: EventDelta, Delta: strings.Repeat("a", 64)}},
		"delta after completed": {completed(), {Kind: EventDelta, Delta: "a"}},
	}
	for name, events := range sequences {
		t.Run(name, func(t *testing.T) {
			viaApply, viaChained := effect, effect
			for index, event := range events {
				event.ExpectedRevision = viaApply.Revision
				want, wantErr := gateway.Apply(viaApply, event)
				got, gotErr := gateway.applyChained(viaChained, event)
				if !errors.Is(gotErr, wantErr) || (wantErr == nil) != (gotErr == nil) || !reflect.DeepEqual(got, want) {
					t.Fatalf("event %d: chained = %+v, %v; Apply = %+v, %v", index, got.Effect, gotErr, want.Effect, wantErr)
				}
				if wantErr != nil {
					return
				}
				if err := gateway.validateEffect(got.Effect); err != nil {
					t.Fatalf("event %d: chained effect fails validation: %v", index, err)
				}
				viaApply, viaChained = want.Effect, got.Effect
			}
		})
	}
}
