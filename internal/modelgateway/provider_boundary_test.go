package modelgateway

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestAdmissionKeepsTheMessagesBoundToThePreparedDigest(t *testing.T) {
	fixture := newFixture(t)
	gateway := fixture.gateway(t)
	request := fixture.admissionRequest()
	want := request.Request.Messages[0]
	fixture.quota.mutate = func(*QuotaPermit) {
		request.Request.Messages[0].Content = "changed during quota admission"
	}
	effect, err := gateway.Admit(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if effect.Request.Messages[0] != want {
		t.Fatal("admitted messages no longer match the request that was counted")
	}
	if err := gateway.validateEffect(effect); err != nil {
		t.Fatalf("admitted an unusable effect: %v", err)
	}
}

type observingModelProvider struct {
	*fakeProvider
	sent Message
}

func (provider *observingModelProvider) Dispatch(ctx context.Context, command DispatchCommand) (ProviderDispatchResult, error) {
	provider.sent = command.Request.Messages[0]
	return provider.fakeProvider.Dispatch(ctx, command)
}

func TestDispatchSendsOnlyTheMessagesValidatedBeforeTheClaim(t *testing.T) {
	fixture := newFixture(t)
	provider := &observingModelProvider{fakeProvider: fixture.provider}
	deps := fixture.dependencies()
	deps.Providers["provider-a"] = provider
	gateway, err := NewGateway(fixture.configuration(), deps)
	if err != nil {
		t.Fatal(err)
	}
	effect := fixture.admit(t, gateway)
	transition := apply(t, gateway, effect, Event{ExpectedRevision: effect.Revision, Kind: EventBeginDispatch})
	want := transition.Dispatch.Request.Messages[0]
	fixture.dispatches.mutate = func(request *DispatchCommitRequest) {
		if request.Command.Request.Messages[0] != want {
			t.Fatal("unexpected claim")
		}
		transition.Dispatch.Request.Messages[0].Content = "changed during the claim"
		transition.Effect.Request.Messages[0].Content = "changed before acceptance"
	}
	execution, err := gateway.ExecuteDispatch(t.Context(), OpaqueAuthority("renewed"), transition)
	if provider.sent != want {
		t.Fatal("provider saw a different message from the durable claim")
	}
	if err != nil || execution.Effect.Request.Messages[0] != want || execution.Stream == nil {
		t.Fatalf("lost provider acceptance: %v", err)
	}
	if err := execution.Stream.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestFailedResumeClosesPartialStreamWithFreshBoundedContext(t *testing.T) {
	for _, scenario := range []struct{ canceled, closeFailed bool }{{false, true}, {true, true}, {true, false}} {
		canceled := scenario.canceled
		fixture := newFixture(t)
		fixture.provider.availability.DurableRequestRetrieval = true
		gateway := fixture.gateway(t)
		effect := fixture.admit(t, gateway)
		effect = apply(t, gateway, effect, Event{ExpectedRevision: effect.Revision, Kind: EventBeginDispatch}).Effect
		effect = apply(t, gateway, effect, Event{ExpectedRevision: effect.Revision, Kind: EventProviderAccepted, ProviderRequestID: "provider-request-1"}).Effect
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		closed := 0
		fixture.provider.stream = &cleanupProviderStream{close: func(cleanup context.Context) error {
			closed++
			if _, bounded := cleanup.Deadline(); !bounded || cleanup.Err() != nil {
				t.Error("cleanup did not receive an independent finite lifetime")
			}
			if scenario.closeFailed {
				return errors.New("private cleanup detail")
			}
			return nil
		}}
		fixture.provider.resumeErr = errors.New("private resume detail")
		if canceled {
			gateway.providers["provider-a"] = cancelingRetriever{fixture.provider, cancel}
		}
		stream, err := gateway.ResumeProviderRequest(ctx, OpaqueAuthority("renewed"), effect)
		if stream != nil || err == nil || errors.Is(err, ErrProviderUnavailable) != (!canceled || scenario.closeFailed) || strings.Contains(err.Error(), "private") ||
			errors.Is(err, context.Canceled) != canceled || closed != 1 || fixture.provider.dispatchCalls != 0 {
			t.Fatalf("canceled=%t: stream=%v err=%v closed=%d dispatches=%d", canceled, stream, err, closed, fixture.provider.dispatchCalls)
		}
	}
}

type cancelingRetriever struct {
	*fakeProvider
	cancel context.CancelFunc
}

func (provider cancelingRetriever) Resume(ctx context.Context, command ProviderResumeCommand) (ProviderStream, error) {
	provider.cancel()
	return provider.fakeProvider.Resume(ctx, command)
}

func TestTypedNilProviderStreamsAreMissing(t *testing.T) {
	fixture := newFixture(t)
	fixture.provider.availability.DurableRequestRetrieval = true
	gateway := fixture.gateway(t)
	effect := fixture.admit(t, gateway)
	transition := apply(t, gateway, effect, Event{ExpectedRevision: effect.Revision, Kind: EventBeginDispatch})
	fixture.provider.stream = (*cleanupProviderStream)(nil)
	execution, err := gateway.ExecuteDispatch(t.Context(), OpaqueAuthority("renewed"), transition)
	if err != nil || execution.Stream != nil || execution.Failure == nil || execution.Failure.Failure != FailureTransportUnknown {
		t.Errorf("dispatch returned a usable stream for a nil adapter: %v", err)
	}
	stream, err := gateway.ResumeProviderRequest(t.Context(), OpaqueAuthority("renewed"), execution.Effect)
	if stream != nil || !errors.Is(err, ErrDurableRetrievalUnavailable) {
		t.Errorf("resume returned a usable stream for a nil adapter: %v", err)
	}
}

type observingAuthority struct {
	*fakeAuthority
	duringValidation func()
}

func (a observingAuthority) ValidateAdmission(ctx context.Context, credential OpaqueAuthority, request AdmissionAuthorityRequest) (ValidatedAuthority, error) {
	a.duringValidation()
	return a.fakeAuthority.ValidateAdmission(ctx, credential, request)
}

func (a observingAuthority) ValidateSettlement(ctx context.Context, credential OpaqueAuthority, request SettlementAuthorityRequest) (ValidatedAuthority, error) {
	a.duringValidation()
	return a.fakeAuthority.ValidateSettlement(ctx, credential, request)
}

func TestProviderClaimsKeepTheEffectCheckedBeforeAuthorityCallbacks(t *testing.T) {
	for _, action := range []string{"resume", "cancel", "settle"} {
		t.Run(action, func(t *testing.T) {
			fixture := newFixture(t)
			fixture.provider.availability.DurableRequestRetrieval = true
			gateway := fixture.gateway(t)
			effect := fixture.admit(t, gateway)
			effect = apply(t, gateway, effect, Event{ExpectedRevision: effect.Revision, Kind: EventBeginDispatch}).Effect
			effect = apply(t, gateway, effect, Event{ExpectedRevision: effect.Revision, Kind: EventProviderAccepted, ProviderRequestID: "provider-request-1"}).Effect
			want := effect.Request.Messages[0]
			gateway.authority = observingAuthority{fixture.authority, func() {
				effect.Request.Messages[0].Content = "changed at validation"
				if effect.Response != nil {
					effect.Response.Text = "changed at validation"
					effect.Response.Usage = Usage{}
				}
			}}
			credential := OpaqueAuthority("renewed")
			switch action {
			case "resume":
				stored := effect
				stored.Request = cloneModelRequest(effect.Request)
				fixture.dispatches.durable = &stored
				stream, err := gateway.ResumeProviderRequest(t.Context(), credential, effect)
				if err != nil {
					t.Fatal(err)
				}
				if err := stream.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				transition := apply(t, gateway, effect, Event{ExpectedRevision: effect.Revision, Kind: EventCancelRequested})
				effect = transition.Effect
				execution, err := gateway.ExecuteCancel(t.Context(), credential, transition)
				if err != nil || execution.Effect.Request.Messages[0] != want {
					t.Fatalf("cancellation lost the validated request: %v", err)
				}
			case "settle":
				effect = apply(t, gateway, effect, Event{ExpectedRevision: effect.Revision, Kind: EventResponseCompleted,
					Response: &ModelResponse{Text: "original", FinishReason: FinishReasonStop, Usage: Usage{InputTokens: 11, OutputTokens: 2}},
				}).Effect
				usage := effect.Response.Usage
				settlement, err := gateway.AuthorizeSettlement(t.Context(), effect, credential)
				if err != nil || settlement.Response == nil || settlement.Response.Text != "original" || settlement.Response.Usage != usage ||
					fixture.dispatches.durable.Response.Text != "original" || settlement.QuotaReceipt.Usage != usage {
					t.Fatalf("settlement no longer matches the authorized response and usage: %v", err)
				}
			}
			if fixture.dispatches.durable.Request.Messages[0] != want {
				t.Fatal("durable claim was changed during authorization")
			}
		})
	}
}
