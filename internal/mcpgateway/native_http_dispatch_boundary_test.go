package mcpgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/celld"
)

func newNativeHTTPBoundedFixture(t *testing.T, target string, timeout, startLease time.Duration) nativeFactoryFixture {
	t.Helper()
	fixture := newNativeHTTPFixture(t, target)
	config := fixture.configuration
	config.Bounds.CancelTimeout = startLease
	repository, err := newNativeRepository(fixture.source, fixture.factory.repository.binding, fixture.factory.repository.check, "native-http-fixture", 128, 1<<20, fixture.factory.repository.now)
	if err != nil {
		t.Fatal(err)
	}
	wire := testMCPHTTPConfig(target)
	wire.MaximumConcurrentRequests = 1
	wire.RequestTimeout = timeout
	factory, err := newNativeFactory(repository, config, map[string]NativeProviderConfig{fixture.effect.ProviderID: {StreamableHTTP: &wire}})
	if err != nil {
		t.Fatal(err)
	}
	fixture.factory = factory
	fixture.configuration = config
	return fixture
}

type nativeHTTPClaimBarrierFault struct {
	*nativeRepositoryFixtureSource
	key string
}

func (source nativeHTTPClaimBarrierFault) DurabilityBarrier(ctx context.Context, commit celld.CommitToken) error {
	if err := source.nativeRepositoryFixtureSource.DurabilityBarrier(ctx, commit); err != nil {
		return err
	}
	source.mu.Lock()
	encoded := bytes.Clone(source.state)
	source.mu.Unlock()
	state, err := decodeNativeState(encoded, commit.ObjectID, 128, 1<<20)
	if err != nil {
		return err
	}
	if state.WireInvocations[source.key].StartClaimed {
		return errors.New("fixture claimed-start durability barrier unavailable")
	}
	return nil
}

func TestNativeHTTPProviderLostClaimBarrierRetainsUnknownAcrossRestart(t *testing.T) {
	var calls atomic.Int32
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); nativeHTTPResult(w, r) })
	fixture := newNativeHTTPBoundedFixture(t, server.URL, 2*time.Second, time.Second)
	_, command, _ := prepareNativeHTTPCommand(t, fixture)
	provider := fixture.factory.providers[fixture.effect.ProviderID]
	fixture.factory.repository.source = nativeHTTPClaimBarrierFault{fixture.source, nativeWireKey(fixture.effect.ProviderID, command.InvocationID, command.Attempt)}
	if _, err := provider.Start(context.Background(), command); !errors.Is(err, ErrStoreUnavailable) || calls.Load() != 0 {
		t.Fatalf("lost claimed-start barrier enabled I/O: error=%v, calls=%d", err, calls.Load())
	}
	fixture.factory.repository.source = fixture.source
	query := LedgerQuery{Scope: command.Scope, Server: command.Server, ToolName: command.ToolName, InvocationID: command.InvocationID, RequestDigest: command.RequestDigest, Negotiation: command.Negotiation, Start: command.Start}
	for reconstruction := 0; reconstruction < 2; reconstruction++ {
		if reconstruction != 0 {
			repository, err := newNativeRepository(fixture.source, fixture.factory.repository.binding, fixture.factory.repository.check, "native-http-fixture", 128, 1<<20, fixture.factory.repository.now)
			if err != nil {
				t.Fatal(err)
			}
			wire := testMCPHTTPConfig(server.URL)
			wire.MaximumConcurrentRequests = 1
			wire.RequestTimeout = 2 * time.Second
			reopened, err := newNativeFactory(repository, fixture.configuration, map[string]NativeProviderConfig{fixture.effect.ProviderID: {StreamableHTTP: &wire}})
			if err != nil {
				t.Fatal(err)
			}
			provider = reopened.providers[fixture.effect.ProviderID]
		}
		if _, err := provider.Start(context.Background(), command); err == nil {
			t.Fatal("a possibly durable wire claim was restarted")
		}
		record, err := provider.Lookup(context.Background(), query)
		if err != nil || record.Status != LedgerUnknown || calls.Load() != 0 {
			t.Fatalf("claimed barrier loss erased its unknown outcome: status=%s, error=%v, calls=%d", record.Status, err, calls.Load())
		}
	}
}

func TestNativeHTTPProviderCancelledQueueLeavesNoWireClaim(t *testing.T) {
	var calls atomic.Int32
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); nativeHTTPResult(w, r) })
	fixture := newNativeHTTPBoundedFixture(t, server.URL, 2*time.Second, time.Second)
	_, command, _ := prepareNativeHTTPCommand(t, fixture)
	provider := fixture.factory.providers[fixture.effect.ProviderID].(*nativeHTTPProvider)
	provider.transport.slots <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := provider.Start(ctx, command)
	<-provider.transport.slots
	if !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 0 {
		t.Fatalf("cancelled queued start: error=%v, calls=%d", err, calls.Load())
	}
	query := LedgerQuery{Scope: command.Scope, Server: command.Server, ToolName: command.ToolName, InvocationID: command.InvocationID, RequestDigest: command.RequestDigest, Negotiation: command.Negotiation, Start: command.Start}
	record, err := provider.Lookup(context.Background(), query)
	if err != nil || record.Status != LedgerAbsent {
		t.Fatalf("queue cancellation created a durable start: status=%s, error=%v", record.Status, err)
	}
	result, err := provider.Start(context.Background(), command)
	if err != nil || result.Call == nil || calls.Load() != 1 {
		t.Fatalf("valid unclaimed retry did not execute exactly once: error=%v, calls=%d", err, calls.Load())
	}
}

func TestNativeHTTPProviderQueuedCallerRetainsConcurrentStartOutcome(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	var calls atomic.Int32
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		nativeHTTPResult(w, r)
	})
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	fixture := newNativeHTTPBoundedFixture(t, server.URL, 5*time.Second, time.Second)
	_, command, _ := prepareNativeHTTPCommand(t, fixture)
	provider := fixture.factory.providers[fixture.effect.ProviderID].(*nativeHTTPProvider)
	provider.transport.slots <- struct{}{}
	// Hold both starts outside the transport until their independent reads
	// have crossed the barrier. Neither has permission to send yet.
	preflight := make(chan struct{})
	reads := 0
	fixture.source.afterBarrier = func() {
		reads++
		if reads == 2 {
			fixture.source.afterBarrier = nil
			close(preflight)
		}
	}
	type result struct {
		start ProviderStartResult
		err   error
	}
	done := make(chan result, 2)
	for range 2 {
		go func() { started, err := provider.Start(context.Background(), command); done <- result{started, err} }()
	}
	select {
	case <-preflight:
	case <-time.After(3 * time.Second):
		t.Fatal("both starts did not finish their native preflight")
	}
	<-provider.transport.slots
	select {
	case queued := <-done:
		var failure *ProviderDispatchError
		if queued.err == nil || errors.As(queued.err, &failure) || queued.start.ProviderRequestID != "" || calls.Load() != 1 {
			t.Fatalf("queued caller invented absence or duplicate dispatch: error=%v, calls=%d", queued.err, calls.Load())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("queued caller ignored its start admission deadline")
	}
	releaseOnce.Do(func() { close(release) })
	select {
	case winner := <-done:
		if winner.err != nil || winner.start.Call == nil || calls.Load() != 1 {
			t.Fatalf("winning invocation was not retained: error=%v, calls=%d", winner.err, calls.Load())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("winning invocation did not finish")
	}
}

func admitNativeHTTPGateway(t *testing.T, fixture nativeFactoryFixture) (*Gateway, Effect) {
	t.Helper()
	provisionNativeFixture(t, fixture)
	gateway, err := NewProductionGateway(fixture.configuration, qualifyNativeFactory(t, fixture))
	if err != nil {
		t.Fatal(err)
	}
	input, err := canonical.Decode(fixture.effect.InputCanonical, canonical.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	effect, err := gateway.Admit(context.Background(), AdmissionRequest{Authority: fixture.bearer, EffectID: fixture.effect.Scope.EffectID, InvocationID: fixture.effect.Scope.InvocationID, RequestDigest: fixture.effect.RequestDigest, Call: CallRequest{ServerID: fixture.effect.ServerID, ToolName: fixture.effect.ToolName, Input: input}})
	if err != nil {
		t.Fatal(err)
	}
	return gateway, effect
}

func TestNativeHTTPGatewayCancellationSurvivesOrdinaryCapacitySaturation(t *testing.T) {
	started := make(chan struct{})
	cancelObserved := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	var calls, cancels atomic.Int32
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		message, _ := decodeMCPMessage(body)
		if message.Method == "notifications/cancelled" {
			cancels.Add(1)
			close(cancelObserved)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		calls.Add(1)
		close(started)
		select {
		case <-cancelObserved:
		case <-release:
		case <-r.Context().Done():
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		nativeHTTPResult(w, r)
	})
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	fixture := newNativeHTTPBoundedFixture(t, server.URL, 5*time.Second, 2*time.Second)
	gateway, effect := admitNativeHTTPGateway(t, fixture)
	done := make(chan struct{})
	go func() { gateway.Execute(context.Background(), fixture.bearer, effect, discardSink()); close(done) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("tool request did not start")
	}
	cancelled, err := gateway.Cancel(context.Background(), fixture.bearer, effect)
	releaseOnce.Do(func() { close(release) })
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("tool request did not finish after cancellation")
	}
	if err != nil || cancels.Load() != 1 || calls.Load() != 1 || cancelled.State != StateUncertain {
		t.Fatalf("saturated cancellation: state=%s, error=%v, notifications=%d, calls=%d", cancelled.State, err, cancels.Load(), calls.Load())
	}
	// HTTP 202 acknowledges the notification, not prevention of the tool.
	stored, err := fixture.factory.repository.Load(context.Background(), effect.Scope.InvocationID)
	if err != nil || stored.Effect.State != StateUncertain || !stored.Effect.CancellationRequested {
		t.Fatalf("cancellation lost its conservative durable fact: state=%s, error=%v", stored.Effect.State, err)
	}
}

func TestNativeHTTPGatewayRechecksLeaseAfterCapacityAdmission(t *testing.T) {
	var calls atomic.Int32
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); nativeHTTPResult(w, r) })
	fixture := newNativeHTTPBoundedFixture(t, server.URL, 2*time.Second, time.Second)
	gateway, effect := admitNativeHTTPGateway(t, fixture)
	provider := fixture.factory.providers[fixture.effect.ProviderID].(*nativeHTTPProvider)
	checked := make(chan struct{})
	resume := make(chan struct{})
	var once sync.Once
	var now atomic.Int64
	now.Store(fixture.now.UnixNano())
	fixture.factory.repository.now = func() time.Time {
		captured := now.Load()
		// The trusted clock hook pauses the final pre-capacity check, after
		// the exact repository start permit exists. Transaction clock reads
		// cannot take this path because the source already owns its mutex.
		if fixture.source.mu.TryLock() {
			encoded := bytes.Clone(fixture.source.state)
			fixture.source.mu.Unlock()
			state, err := decodeNativeState(encoded, "native-http-fixture", 128, 1<<20)
			if err == nil && len(state.Repository.providerStarts) != 0 {
				once.Do(func() {
					provider.transport.slots <- struct{}{}
					close(checked)
					<-resume
				})
			}
		}
		return time.Unix(0, captured)
	}
	type outcome struct {
		effect Effect
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		next, err := gateway.Execute(context.Background(), fixture.bearer, effect, discardSink())
		done <- outcome{next, err}
	}()
	select {
	case <-checked:
	case <-time.After(3 * time.Second):
		t.Fatal("native start did not reach capacity admission")
	}
	now.Store(fixture.now.Add(2 * time.Second).UnixNano())
	close(resume)
	<-provider.transport.slots
	select {
	case result := <-done:
		attempt, ok := result.effect.CurrentAttempt()
		if result.err != nil || calls.Load() != 0 || !ok || attempt.Failure != FailureDefinitelyNotSent {
			t.Fatalf("expired queued start: state=%s, error=%v, calls=%d, failure=%s", result.effect.State, result.err, calls.Load(), attempt.Failure)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("queued expired invocation did not return")
	}
}

func TestNativeHTTPGatewayCompletionBudgetIsIndependentOfStartLease(t *testing.T) {
	var calls atomic.Int32
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(1100 * time.Millisecond)
		nativeHTTPResult(w, r)
	})
	fixture := newNativeHTTPBoundedFixture(t, server.URL, 3*time.Second, 750*time.Millisecond)
	fixture.factory.repository.now = time.Now
	fixture.grant.ExpiresAtUnixNano = time.Now().Add(time.Minute).UnixNano()
	gateway, effect := admitNativeHTTPGateway(t, fixture)
	terminal, err := gateway.Execute(context.Background(), fixture.bearer, effect, discardSink())
	if err != nil || terminal.State != StateCompleted || calls.Load() != 1 || !json.Valid(terminal.Output) {
		t.Fatalf("completion outlived start lease: state=%s, error=%v, calls=%d", terminal.State, err, calls.Load())
	}
}

func TestNativeHTTPCancellationCapacityIsReservedAndBounded(t *testing.T) {
	var calls atomic.Int32
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusAccepted)
	})
	config := testMCPHTTPConfig(server.URL)
	config.MaximumConcurrentRequests = 1
	config.RequestTimeout = 50 * time.Millisecond
	transport, err := NewStreamableHTTPTransport(config)
	if err != nil {
		t.Fatal(err)
	}
	if cap(transport.cancelSlot) != 1 || cap(transport.cancelAdmission) != 2 {
		t.Fatal("expected one active cancellation and one pending cancellation")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	lease := time.Now().Add(time.Minute).UnixNano()
	request := MCPWireRequest{TargetRef: "registry/test", ConnectionRef: "private-native-fixture-session", MessageJSON: []byte(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"call"}}`)}
	tool := request
	tool.MessageJSON = []byte(`{"jsonrpc":"2.0","method":"tools/call","id":"call","params":{}}`)
	if err := transport.sendCancellation(ctx, tool, lease, time.Now); !errors.Is(err, ErrProtocolMismatch) {
		t.Fatalf("ordinary tool call entered reserved capacity: %v", err)
	}
	transport.cancelSlot <- struct{}{}
	transport.cancelAdmission <- struct{}{}
	transport.cancelAdmission <- struct{}{}
	if err := transport.sendCancellation(ctx, request, lease, time.Now); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("excess cancellation waited for capacity: %v", err)
	}
	<-transport.cancelAdmission
	if err := transport.sendCancellation(ctx, request, lease, time.Now); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("pending cancellation ignored its own deadline: %v", err)
	}
	<-transport.cancelAdmission
	<-transport.cancelSlot
	// The clock can move past the lease as capacity becomes available.
	now := time.Now()
	clock := func() time.Time {
		observed := now
		now = time.Unix(0, lease)
		return observed
	}
	if err := transport.sendCancellation(ctx, request, lease, clock); !errors.Is(err, ErrDispatchNotDurable) {
		t.Fatalf("sent a cancellation after lease expiry: %v", err)
	}
	if calls.Load() != 0 || len(transport.cancelAdmission) != 0 || len(transport.cancelSlot) != 0 || len(transport.slots) != 0 {
		t.Fatal("rejected cancellation leaked capacity or made an external request")
	}
}

func TestNativeHTTPProviderBoundsCapacityWaitBeforeLeaseExpiry(t *testing.T) {
	var calls atomic.Int32
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); nativeHTTPResult(w, r) })
	fixture := newNativeHTTPBoundedFixture(t, server.URL, 200*time.Millisecond, time.Second)
	_, command, _ := prepareNativeHTTPCommand(t, fixture)
	provider := fixture.factory.providers[fixture.effect.ProviderID].(*nativeHTTPProvider)
	provider.transport.slots <- struct{}{}
	defer func() { <-provider.transport.slots }()
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	_, err := provider.Start(ctx, command)
	var failure *ProviderDispatchError
	if !errors.As(err, &failure) || failure.Classification() != DispatchDefinitelyNotSent || !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("HTTP capacity wait exceeded its budget: error=%v, caller=%v", err, ctx.Err())
	}
	record, err := provider.Lookup(ctx, LedgerQuery{Scope: command.Scope, Server: command.Server, ToolName: command.ToolName, InvocationID: command.InvocationID, RequestDigest: command.RequestDigest, Negotiation: command.Negotiation, Start: command.Start})
	if err != nil || record.Status != LedgerAbsent || calls.Load() != 0 {
		t.Fatalf("capacity timeout claimed a wire start: status=%s, error=%v, calls=%d", record.Status, err, calls.Load())
	}
}

// Delay one caller after it has observed the unclaimed row, outside the
// transaction lock. A second caller can finish its entire capacity wait.
type heldNativeHTTPPreflight struct {
	*nativeRepositoryFixtureSource
	held    atomic.Bool
	ready   chan struct{}
	release chan struct{}
}

func (source *heldNativeHTTPPreflight) DurabilityBarrier(ctx context.Context, commit celld.CommitToken) error {
	if err := source.nativeRepositoryFixtureSource.DurabilityBarrier(ctx, commit); err != nil {
		return err
	}
	if source.held.CompareAndSwap(false, true) {
		close(source.ready)
		select {
		case <-source.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func TestNativeHTTPCapacityTimeoutFencesDelayedDuplicate(t *testing.T) {
	var calls atomic.Int32
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); nativeHTTPResult(w, r) })
	fixture := newNativeHTTPBoundedFixture(t, server.URL, 200*time.Millisecond, time.Second)
	_, command, _ := prepareNativeHTTPCommand(t, fixture)
	provider := fixture.factory.providers[fixture.effect.ProviderID].(*nativeHTTPProvider)
	source := &heldNativeHTTPPreflight{nativeRepositoryFixtureSource: fixture.source, ready: make(chan struct{}), release: make(chan struct{})}
	fixture.factory.repository.source = source
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	delayed := make(chan error, 1)
	go func() {
		_, err := provider.Start(ctx, command)
		delayed <- err
	}()
	select {
	case <-source.ready:
	case <-ctx.Done():
		t.Fatal("duplicate did not reach preflight")
	}

	provider.transport.slots <- struct{}{}
	_, timeoutErr := provider.Start(ctx, command)
	<-provider.transport.slots
	close(source.release)
	delayedErr := <-delayed
	for _, err := range []error{timeoutErr, delayedErr} {
		var failure *ProviderDispatchError
		if !errors.As(err, &failure) || failure.Classification() != DispatchDefinitelyNotSent || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("conflicting outcomes after queue timeout: first=%v delayed=%v calls=%d", timeoutErr, delayedErr, calls.Load())
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("delayed duplicate dispatched after definite non-dispatch: %d calls", calls.Load())
	}
}

func TestNativeHTTPCapacityTimeoutRequiresDurableAbsence(t *testing.T) {
	var calls atomic.Int32
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); nativeHTTPResult(w, r) })
	fixture := newNativeHTTPBoundedFixture(t, server.URL, 200*time.Millisecond, time.Second)
	_, command, _ := prepareNativeHTTPCommand(t, fixture)
	provider := fixture.factory.providers[fixture.effect.ProviderID].(*nativeHTTPProvider)
	// Let the preflight read through, then lose the acknowledgement for the
	// transaction that closes the attempt. No definite result is safe yet.
	fixture.source.afterBarrier = func() {
		fixture.source.afterBarrier = func() {
			fixture.source.barrierError = errors.New("lost capacity timeout barrier")
		}
	}
	provider.transport.slots <- struct{}{}
	_, err := provider.Start(context.Background(), command)
	<-provider.transport.slots
	var failure *ProviderDispatchError
	if !errors.Is(err, ErrStoreUnavailable) || errors.As(err, &failure) {
		t.Fatalf("reported definite non-dispatch without a barrier: %v", err)
	}
	fixture.source.afterBarrier = nil
	fixture.source.barrierError = nil

	repository, err := newNativeRepository(fixture.source, fixture.factory.repository.binding, fixture.factory.repository.check, "native-http-fixture", 128, 1<<20, fixture.factory.repository.now)
	if err != nil {
		t.Fatal(err)
	}
	wire := provider.transport.config
	reopened, err := newNativeFactory(repository, fixture.configuration, map[string]NativeProviderConfig{fixture.effect.ProviderID: {StreamableHTTP: &wire}})
	if err != nil {
		t.Fatal(err)
	}
	retry := reopened.providers[fixture.effect.ProviderID]
	_, err = retry.Start(context.Background(), command)
	if !errors.As(err, &failure) || failure.Classification() != DispatchDefinitelyNotSent || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("restarted provider lost the unacknowledged rejection: %v", err)
	}
	record, err := retry.Lookup(context.Background(), LedgerQuery{Scope: command.Scope, Server: command.Server, ToolName: command.ToolName, InvocationID: command.InvocationID, RequestDigest: command.RequestDigest, Negotiation: command.Negotiation, Start: command.Start})
	if err != nil || record.Status != LedgerAbsent || record.ProviderRequestID != "" || calls.Load() != 0 {
		t.Fatalf("restarted timeout was not absent: status=%s error=%v calls=%d", record.Status, err, calls.Load())
	}
}
