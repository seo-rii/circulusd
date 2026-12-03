package secret_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/secret"
)

// gatedGateway parks every Dispatch until the test releases it, so tests can
// hold several uses of one secret in flight at the same time.
type gatedGateway struct {
	recordingGateway
	entered chan struct{}
	release chan struct{}
	inFlight,
	maxInFlight int
	dispatch func(context.Context) error
}

func newGatedGateway() *gatedGateway {
	return &gatedGateway{
		recordingGateway: recordingGateway{response: []byte("ok")},
		entered:          make(chan struct{}, 16), release: make(chan struct{}, 16),
	}
}

func (gateway *gatedGateway) Dispatch(
	ctx context.Context,
	dispatch secret.GatewayDispatch,
	credential secret.CredentialMaterial,
) (secret.GatewayResponse, error) {
	gateway.mu.Lock()
	gateway.inFlight++
	if gateway.inFlight > gateway.maxInFlight {
		gateway.maxInFlight = gateway.inFlight
	}
	gateway.calls++
	gateway.credential = append([]byte(nil), credential.Value...)
	hook := gateway.dispatch
	gateway.mu.Unlock()
	defer func() {
		gateway.mu.Lock()
		gateway.inFlight--
		gateway.mu.Unlock()
	}()
	gateway.entered <- struct{}{}
	if hook != nil {
		if err := hook(ctx); err != nil {
			return secret.GatewayResponse{}, err
		}
	} else {
		select {
		case <-gateway.release:
		case <-time.After(5 * time.Second):
			return secret.GatewayResponse{}, errors.New("test gateway was never released")
		}
	}
	return secret.GatewayResponse{
		Payload: append([]byte(nil), gateway.response...), Recovery: dispatch.Recovery,
		RecoveryDurable: true,
	}, nil
}

type gatewayFixture struct {
	store   *durableMemoryStore
	service *secret.Service
	record  secret.Record
}

func newGatewayFixture(t *testing.T, gateway secret.GatewayDispatcher, configure func(*secret.Config)) gatewayFixture {
	t.Helper()
	return newGatewayFixtureWithStore(t, newDurableMemoryStore(), gateway, configure)
}

func newGatewayFixtureWithStore(
	t *testing.T,
	store *durableMemoryStore,
	gateway secret.GatewayDispatcher,
	configure func(*secret.Config),
) gatewayFixture {
	t.Helper()
	record := secret.Record{
		SecretID: "secret_shared_model_key", TenantID: tenantID, Version: 1,
		Exposure: secret.ExposureGatewayHeader, Value: []byte("shared-tenant-model-key"),
		InjectionName: "Authorization", Endpoint: "https://model.internal/v1",
		Audience: "model.internal", Active: true,
	}
	if err := store.CompareAndSwap(context.Background(), 0, record); err != nil {
		t.Fatalf("CompareAndSwap(create) error = %v", err)
	}
	config := secret.Config{
		Store: store, Authorizer: &allowingAuthorizer{}, Audit: &recordingAudit{durable: true},
		Gateway: gateway, MaximumRequestBytes: 1024, MaximumResponseBytes: 1024,
	}
	if configure != nil {
		configure(&config)
	}
	service, err := newTestService(config)
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return gatewayFixture{store: store, service: service, record: record}
}

func sessionAccess(session string) secret.AccessContext {
	value := access()
	value.SessionID = "sess_" + session + strings.Repeat("A", 26-len(session))
	return value
}

func (fixture gatewayFixture) use(ctx context.Context, authority secret.AccessContext) (
	secret.GatewayResponse,
	error,
) {
	handle, err := fixture.service.IssueHandle(ctx, secret.IssueRequest{
		Access: authority, SecretID: fixture.record.SecretID, Exposure: fixture.record.Exposure,
		Endpoint: fixture.record.Endpoint, Audience: fixture.record.Audience,
	})
	if err != nil {
		return secret.GatewayResponse{}, fmt.Errorf("IssueHandle(): %w", err)
	}
	return fixture.service.UseGateway(ctx, secret.GatewayUseRequest{
		Access: authority, Handle: handle, Endpoint: fixture.record.Endpoint,
		Audience: fixture.record.Audience, Payload: []byte("request"),
	})
}

func (fixture gatewayFixture) rotate(ctx context.Context) error {
	rotated := fixture.record
	rotated.Version = 2
	rotated.Value = []byte("rotated-tenant-model-key")
	return fixture.store.CompareAndSwap(ctx, 1, rotated)
}

func TestGatewayUsesOfOneSecretRunConcurrently(t *testing.T) {
	ctx := context.Background()
	gateway := newGatedGateway()
	fixture := newGatewayFixture(t, gateway, nil)
	const uses = 3
	results := make(chan error, uses)
	for index := 0; index < uses; index++ {
		authority := sessionAccess(fmt.Sprintf("C%c", 'B'+index))
		go func() {
			_, err := fixture.use(ctx, authority)
			results <- err
		}()
	}
	for index := 0; index < uses; index++ {
		select {
		case <-gateway.entered:
		case err := <-results:
			t.Fatalf("concurrent UseGateway() of one secret returned before dispatch: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("concurrent uses never reached the gateway")
		}
	}
	for index := 0; index < uses; index++ {
		gateway.release <- struct{}{}
	}
	for index := 0; index < uses; index++ {
		if err := <-results; err != nil {
			t.Fatalf("concurrent UseGateway() error = %v", err)
		}
	}
	if gateway.maxInFlight != uses {
		t.Fatalf("concurrent dispatches = %d, want %d", gateway.maxInFlight, uses)
	}
	if err := fixture.rotate(ctx); err != nil {
		t.Fatalf("CompareAndSwap(after all uses ended) error = %v", err)
	}
}

func TestRotationWaitsForEveryConcurrentUse(t *testing.T) {
	ctx := context.Background()
	gateway := newGatedGateway()
	fixture := newGatewayFixture(t, gateway, nil)
	results := make(chan error, 2)
	for _, session := range []string{"RB", "RC"} {
		authority := sessionAccess(session)
		go func() {
			_, err := fixture.use(ctx, authority)
			results <- err
		}()
	}
	for index := 0; index < 2; index++ {
		select {
		case <-gateway.entered:
		case err := <-results:
			t.Fatalf("UseGateway() returned before dispatch: %v", err)
		}
	}
	if err := fixture.rotate(ctx); !errors.Is(err, secret.ErrStoreInUse) {
		t.Fatalf("CompareAndSwap(two uses in flight) error = %v, want ErrStoreInUse", err)
	}
	gateway.release <- struct{}{}
	if err := <-results; err != nil {
		t.Fatalf("first UseGateway() error = %v", err)
	}
	if err := fixture.rotate(ctx); !errors.Is(err, secret.ErrStoreInUse) {
		t.Fatalf("CompareAndSwap(one use still in flight) error = %v, want ErrStoreInUse", err)
	}
	gateway.release <- struct{}{}
	if err := <-results; err != nil {
		t.Fatalf("second UseGateway() error = %v", err)
	}
	if err := fixture.rotate(ctx); err != nil {
		t.Fatalf("CompareAndSwap(after uses ended) error = %v", err)
	}
	if string(gateway.credential) != "shared-tenant-model-key" {
		t.Fatalf("in-flight uses observed rotated value %q", gateway.credential)
	}
}

func TestCancelledGatewayDispatchSurfacesContextAndIsolatesOnlyItsRecovery(t *testing.T) {
	gateway := newGatedGateway()
	gateway.dispatch = func(ctx context.Context) error {
		<-ctx.Done()
		return fmt.Errorf("transport Authorization: Bearer shared-tenant-model-key: %w", ctx.Err())
	}
	fixture := newGatewayFixture(t, gateway, nil)
	cancelled, cancel := context.WithCancel(context.Background())
	results := make(chan struct {
		response secret.GatewayResponse
		err      error
	}, 1)
	go func() {
		response, err := fixture.use(cancelled, sessionAccess("XB"))
		results <- struct {
			response secret.GatewayResponse
			err      error
		}{response, err}
	}()
	<-gateway.entered
	cancel()
	result := <-results
	if !errors.Is(result.err, context.Canceled) || !errors.Is(result.err, secret.ErrGatewayFailed) {
		t.Fatalf("UseGateway(cancelled) error = %v, want context.Canceled and ErrGatewayFailed", result.err)
	}
	if strings.Contains(fmt.Sprint(result.err), "shared-tenant-model-key") {
		t.Fatalf("UseGateway(cancelled) leaked credential in error: %v", result.err)
	}
	if result.response.Recovery.RecoveryID == "" {
		t.Fatal("uncertain cancelled dispatch returned no recovery binding")
	}

	gateway.mu.Lock()
	gateway.dispatch = nil
	gateway.mu.Unlock()
	gateway.release <- struct{}{}
	response, err := fixture.use(context.Background(), sessionAccess("XC"))
	if err != nil || string(response.Payload) != "ok" {
		t.Fatalf("UseGateway(other session after cancellation) = %q, %v", response.Payload, err)
	}
	if err := fixture.rotate(context.Background()); !errors.Is(err, secret.ErrStoreInUse) {
		t.Fatalf("CompareAndSwap(uncertain recovery held) error = %v, want ErrStoreInUse", err)
	}
	if _, err := fixture.service.RecoverGateway(context.Background(), secret.GatewayRecoveryRequest{
		Authority: secret.RecoveryAuthority{TenantID: tenantID, SubjectID: subjectID},
		Recovery:  result.response.Recovery,
	}); err != nil {
		t.Fatalf("RecoverGateway() error = %v", err)
	}
	if err := fixture.rotate(context.Background()); err != nil {
		t.Fatalf("CompareAndSwap(after recovery) error = %v", err)
	}
}

func TestGatewayDispatchDeadlineSurfacesDeadlineExceeded(t *testing.T) {
	gateway := newGatedGateway()
	gateway.dispatch = func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	fixture := newGatewayFixture(t, gateway, nil)
	handle, err := fixture.service.IssueHandle(context.Background(), secret.IssueRequest{
		Access: access(), SecretID: fixture.record.SecretID, Exposure: fixture.record.Exposure,
		Endpoint: fixture.record.Endpoint, Audience: fixture.record.Audience,
	})
	if err != nil {
		t.Fatalf("IssueHandle() error = %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = fixture.service.UseGateway(ctx, secret.GatewayUseRequest{
		Access: access(), Handle: handle, Endpoint: fixture.record.Endpoint,
		Audience: fixture.record.Audience, Payload: []byte("request"),
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("UseGateway(deadline) error = %v, want context.DeadlineExceeded", err)
	}
}

func TestUncertainSandboxRecoveryDoesNotBlockOtherInvocations(t *testing.T) {
	ctx := context.Background()
	store := newDurableMemoryStore()
	record := secret.Record{
		SecretID: "secret_shared_sandbox", TenantID: tenantID, Version: 1,
		Exposure: secret.ExposureSandboxEnv, Value: []byte("sandbox-value"),
		InjectionName: "SERVICE_TOKEN", Active: true,
	}
	if err := store.CompareAndSwap(ctx, 0, record); err != nil {
		t.Fatalf("CompareAndSwap() error = %v", err)
	}
	sandbox := &recordingSandbox{
		receipt:           secret.SandboxCleanupReceipt{InvocationID: invocationID},
		quarantineDurable: false,
	}
	service, err := newTestService(secret.Config{
		Store: store, Authorizer: &allowingAuthorizer{}, Audit: &recordingAudit{durable: true},
		Sandbox: sandbox, MaximumRequestBytes: 1024, MaximumResponseBytes: 1024,
	})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	use := func(invocation string) (secret.SandboxCleanupReceipt, error) {
		handle, err := service.IssueHandle(ctx, secret.IssueRequest{
			Access: access(), SecretID: record.SecretID, Exposure: record.Exposure,
			InvocationID: invocation,
		})
		if err != nil {
			t.Fatalf("IssueHandle() error = %v", err)
		}
		return service.UseSandbox(ctx, secret.SandboxUseRequest{
			Access: access(), Handle: handle, InvocationID: invocation,
			BaseCacheKey: "sha256:" + strings.Repeat("c", 64),
		})
	}
	if _, err := use(invocationID); !errors.Is(err, secret.ErrContainmentUnconfirmed) {
		t.Fatalf("UseSandbox(uncontained) error = %v, want ErrContainmentUnconfirmed", err)
	}
	const otherInvocation = "inv_BBBBBBBBBBBBBBBBBBBBBBBBBA"
	sandbox.receipt = secret.SandboxCleanupReceipt{InvocationID: otherInvocation, EnvironmentCleared: true}
	if _, err := use(otherInvocation); err != nil {
		t.Fatalf("UseSandbox(other invocation while one recovery pends) error = %v", err)
	}
}

type manualClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *manualClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *manualClock) Advance(duration time.Duration) {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	clock.now = clock.now.Add(duration)
}

func pendingRecoveries(t *testing.T, service *secret.Service) []secret.UseRecoveryBinding {
	t.Helper()
	page, err := service.ListPendingRecoveries(context.Background(), secret.PendingRecoveryRequest{
		Authority: secret.RecoveryAuthority{TenantID: tenantID, SubjectID: subjectID}, Limit: 10,
	})
	if err != nil {
		t.Fatalf("ListPendingRecoveries() error = %v", err)
	}
	return page.Recoveries
}

func TestNotDispatchedGatewayFailureReleasesItsLease(t *testing.T) {
	ctx := context.Background()
	gateway := newGatedGateway()
	gateway.dispatch = func(context.Context) error {
		return fmt.Errorf("dial refused before writing Bearer shared-tenant-model-key: %w", secret.ErrGatewayNotDispatched)
	}
	fixture := newGatewayFixture(t, gateway, nil)
	response, err := fixture.use(ctx, access())
	if !errors.Is(err, secret.ErrGatewayNotDispatched) || !errors.Is(err, secret.ErrGatewayFailed) {
		t.Fatalf("UseGateway(not dispatched) error = %v, want ErrGatewayNotDispatched", err)
	}
	if strings.Contains(fmt.Sprint(err), "shared-tenant-model-key") {
		t.Fatalf("UseGateway(not dispatched) leaked dependency error: %v", err)
	}
	if response.Recovery != (secret.GatewayRecoveryReference{}) {
		t.Fatalf("definitely-not-sent dispatch returned a recovery binding: %#v", response.Recovery)
	}
	if pending := pendingRecoveries(t, fixture.service); len(pending) != 0 {
		t.Fatalf("definitely-not-sent dispatch left %d pending recoveries", len(pending))
	}
	if err := fixture.rotate(ctx); err != nil {
		t.Fatalf("CompareAndSwap(after not-dispatched failure) error = %v", err)
	}
}

func TestUncertainGatewayRecoveryHoldExpiresForRotation(t *testing.T) {
	start := time.Date(2026, time.November, 28, 9, 0, 0, 0, time.UTC)
	for name, scenario := range map[string]struct {
		hold      time.Duration
		authority time.Duration
		expiresIn time.Duration
	}{
		"configured hold":         {hold: time.Minute, authority: time.Hour, expiresIn: time.Minute},
		"authority deadline caps": {hold: 10 * time.Minute, authority: 30 * time.Second, expiresIn: 30 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			clock := &manualClock{now: start}
			gateway := newGatedGateway()
			gateway.dispatch = func(context.Context) error { return errors.New("response lost after write") }
			fixture := newGatewayFixtureWithStore(t, newDurableMemoryStoreWithClock(clock.Now), gateway,
				func(config *secret.Config) {
					config.Now = clock.Now
					config.RecoveryHold = scenario.hold
				})
			authority := access()
			authority.AuthorityExpiresAt = start.Add(scenario.authority)
			response, err := fixture.use(ctx, authority)
			if !errors.Is(err, secret.ErrGatewayFailed) || response.Recovery.RecoveryID == "" {
				t.Fatalf("UseGateway(uncertain) = %#v, %v, want recoverable ErrGatewayFailed", response, err)
			}
			clock.Advance(scenario.expiresIn - time.Second)
			if err := fixture.rotate(ctx); !errors.Is(err, secret.ErrStoreInUse) {
				t.Fatalf("CompareAndSwap(before hold expiry) error = %v, want ErrStoreInUse", err)
			}
			clock.Advance(time.Second)
			if pending := pendingRecoveries(t, fixture.service); len(pending) != 1 ||
				pending[0] != response.Recovery {
				t.Fatalf("expired hold left pending recoveries %#v, want the uncertain use", pending)
			}
			if err := fixture.rotate(ctx); err != nil {
				t.Fatalf("CompareAndSwap(after hold expiry) error = %v", err)
			}
			if _, err := fixture.service.RecoverGateway(ctx, secret.GatewayRecoveryRequest{
				Authority: secret.RecoveryAuthority{TenantID: tenantID, SubjectID: subjectID},
				Recovery:  response.Recovery,
			}); err != nil {
				t.Fatalf("RecoverGateway(after rotation) error = %v", err)
			}
			if pending := pendingRecoveries(t, fixture.service); len(pending) != 0 {
				t.Fatalf("completed recovery still pending: %#v", pending)
			}
		})
	}
}

func TestServiceRejectsOutOfRangeRecoveryHold(t *testing.T) {
	for _, hold := range []time.Duration{-time.Second, time.Hour + time.Second} {
		_, err := newTestService(secret.Config{
			Store: newDurableMemoryStore(), Authorizer: &allowingAuthorizer{},
			Audit: &recordingAudit{durable: true}, RecoveryHold: hold,
			MaximumRequestBytes: 1024, MaximumResponseBytes: 1024,
		})
		if !errors.Is(err, secret.ErrInvalidConfig) {
			t.Fatalf("NewService(RecoveryHold %v) error = %v, want ErrInvalidConfig", hold, err)
		}
	}
}

func TestStoreErrorsAreClassifiedWithErrorsIs(t *testing.T) {
	newStore := func() *observingStore {
		return &observingStore{record: secret.Record{
			SecretID: "secret_classified", TenantID: tenantID, Version: 1,
			Exposure: secret.ExposureProxyOnly, Value: []byte("classified-value"),
			InjectionName: "Authorization", Endpoint: "https://proxy.internal",
			Audience: "proxy.internal", Active: true,
		}}
	}
	issue := func(t *testing.T, store *observingStore) (*secret.Service, secret.Handle, error) {
		t.Helper()
		service, err := newTestService(secret.Config{
			Store: store, Authorizer: &allowingAuthorizer{}, Audit: &recordingAudit{durable: true},
			Gateway: &recordingGateway{}, MaximumRequestBytes: 1024, MaximumResponseBytes: 1024,
		})
		if err != nil {
			t.Fatalf("NewService() error = %v", err)
		}
		handle, err := service.IssueHandle(context.Background(), secret.IssueRequest{
			Access: access(), SecretID: store.record.SecretID, Exposure: store.record.Exposure,
			Endpoint: store.record.Endpoint, Audience: store.record.Audience,
		})
		return service, handle, err
	}
	t.Run("wrapped not found", func(t *testing.T) {
		store := newStore()
		store.getErr = fmt.Errorf("row lookup: %w", secret.ErrSecretNotFound)
		if _, _, err := issue(t, store); !errors.Is(err, secret.ErrSecretNotFound) ||
			errors.Is(err, secret.ErrStoreUnavailable) {
			t.Fatalf("IssueHandle(wrapped not found) error = %v, want ErrSecretNotFound", err)
		}
	})
	t.Run("transient lookup", func(t *testing.T) {
		store := newStore()
		store.getErr = errors.New("connection reset")
		if _, _, err := issue(t, store); !errors.Is(err, secret.ErrStoreUnavailable) ||
			errors.Is(err, secret.ErrSecretNotFound) {
			t.Fatalf("IssueHandle(transient) error = %v, want ErrStoreUnavailable", err)
		}
	})
	for name, scenario := range map[string]struct {
		beginErr error
		want     error
		notWant  error
	}{
		"wrapped stale": {
			beginErr: fmt.Errorf("version moved: %w", secret.ErrSecretNotFound),
			want:     secret.ErrStaleHandle, notWant: secret.ErrStoreUnavailable,
		},
		"wrapped in use": {
			beginErr: fmt.Errorf("fenced: %w", secret.ErrStoreInUse),
			want:     secret.ErrStoreInUse, notWant: secret.ErrStaleHandle,
		},
		"transient begin": {
			beginErr: errors.New("commit acknowledgement lost"),
			want:     secret.ErrStoreUnavailable, notWant: secret.ErrStaleHandle,
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := newStore()
			service, handle, err := issue(t, store)
			if err != nil {
				t.Fatalf("IssueHandle() error = %v", err)
			}
			store.beginErr = scenario.beginErr
			_, err = service.UseGateway(context.Background(), secret.GatewayUseRequest{
				Access: access(), Handle: handle, Endpoint: store.record.Endpoint,
				Audience: store.record.Audience, Payload: []byte("request"),
			})
			if !errors.Is(err, scenario.want) || errors.Is(err, scenario.notWant) {
				t.Fatalf("UseGateway(%s) error = %v, want %v and not %v", name, err, scenario.want, scenario.notWant)
			}
		})
	}
}

func TestSandboxEnvRejectsExecutionControllingNames(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{
		"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PATH", "BASH_ENV", "ENV", "NODE_OPTIONS",
		"PYTHONPATH", "PYTHONSTARTUP", "PERL5OPT", "RUBYOPT", "JAVA_TOOL_OPTIONS", "GCONV_PATH",
		"CIRCULUSD_SANDBOX_TOKEN",
	} {
		record := secret.Record{
			SecretID: "secret_env_denied", TenantID: tenantID, Version: 1,
			Exposure: secret.ExposureSandboxEnv, Value: []byte("value"), InjectionName: name, Active: true,
		}
		if err := newDurableMemoryStore().CompareAndSwap(ctx, 0, record); !errors.Is(err, secret.ErrInvalidRequest) {
			t.Fatalf("CompareAndSwap(sandbox-env %s) error = %v, want ErrInvalidRequest", name, err)
		}
	}
	for _, name := range []string{"SERVICE_TOKEN", "OPENAI_API_KEY", "MY_PATH", "XLD_PRELOAD"} {
		record := secret.Record{
			SecretID: "secret_env_allowed", TenantID: tenantID, Version: 1,
			Exposure: secret.ExposureSandboxEnv, Value: []byte("value"), InjectionName: name, Active: true,
		}
		if err := newDurableMemoryStore().CompareAndSwap(ctx, 0, record); err != nil {
			t.Fatalf("CompareAndSwap(sandbox-env %s) error = %v", name, err)
		}
	}
}

// A dispatch that is still running has a lease and a recovery binding. It must
// not be offered to a reconciler: completing it would drop the rotation fence
// under the live request.
func TestRunningGatewayUseIsNotAPendingRecovery(t *testing.T) {
	ctx := context.Background()
	gateway := newGatedGateway()
	fixture := newGatewayFixture(t, gateway, nil)

	result := make(chan error, 1)
	go func() {
		_, err := fixture.use(ctx, sessionAccess("A"))
		result <- err
	}()
	<-gateway.entered
	if pending := pendingRecoveries(t, fixture.service); len(pending) != 0 {
		t.Fatalf("pending recoveries during a healthy dispatch = %d, want 0", len(pending))
	}
	if err := fixture.rotate(ctx); !errors.Is(err, secret.ErrStoreInUse) {
		t.Fatalf("rotate(during dispatch) error = %v, want ErrStoreInUse", err)
	}
	gateway.release <- struct{}{}
	if err := <-result; err != nil {
		t.Fatalf("UseGateway() error = %v", err)
	}
	if pending := pendingRecoveries(t, fixture.service); len(pending) != 0 {
		t.Fatalf("pending recoveries after a completed dispatch = %d, want 0", len(pending))
	}
	if err := fixture.rotate(ctx); err != nil {
		t.Fatalf("rotate(after dispatch) error = %v", err)
	}
}

// A dependency panic leaves the lease active without a hold. The use must be
// enumerated at once, not only after its authority deadline.
func TestGatewayPanicLeavesAnEnumerablePendingRecovery(t *testing.T) {
	ctx := context.Background()
	gateway := newGatedGateway()
	gateway.dispatch = func(context.Context) error { panic("gateway adapter panic") }
	fixture := newGatewayFixture(t, gateway, nil)

	func() {
		defer func() {
			if recovered := recover(); recovered == nil {
				t.Fatal("UseGateway() did not propagate the dependency panic")
			}
		}()
		_, _ = fixture.use(ctx, sessionAccess("A"))
	}()
	if pending := pendingRecoveries(t, fixture.service); len(pending) != 1 {
		t.Fatalf("pending recoveries after a dispatch panic = %d, want 1", len(pending))
	}
	if err := fixture.rotate(ctx); !errors.Is(err, secret.ErrStoreInUse) {
		t.Fatalf("rotate(after dispatch panic) error = %v, want ErrStoreInUse", err)
	}
}
