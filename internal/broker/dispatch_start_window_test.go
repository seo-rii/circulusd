package broker

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// steppedClock returns its readings in order and then repeats the last one,
// so a test states exactly how much time each consumer step took.
type steppedClock struct {
	mu       sync.Mutex
	readings []time.Time
}

func (clock *steppedClock) now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	reading := clock.readings[0]
	if len(clock.readings) > 1 {
		clock.readings = clock.readings[1:]
	}
	return reading
}

func elapsedClock(steps ...time.Duration) *steppedClock {
	start := time.Unix(1_700_000_000, 0)
	clock := &steppedClock{readings: []time.Time{start}}
	for _, step := range steps {
		start = start.Add(step)
		clock.readings = append(clock.readings, start)
	}
	return clock
}

type capturingDispatchClaimer struct {
	mu       sync.Mutex
	requests []DispatchStartRequest
}

func (claimer *capturingDispatchClaimer) ClaimDispatchStart(_ context.Context, request DispatchStartRequest) (DispatchStartClaim, error) {
	claimer.mu.Lock()
	defer claimer.mu.Unlock()
	claimer.requests = append(claimer.requests, request)
	return DispatchStartClaim{Fresh: true, Permit: DispatchStartPermit{
		Dispatch: request.Dispatch, Opaque: "start", CommandDigest: request.CommandDigest,
		EventSequence: request.Dispatch.EventSequence + 1, Durable: true,
	}}, nil
}

type budgetDispatchStarter struct {
	mu        sync.Mutex
	calls     int
	remaining time.Duration
}

func (starter *budgetDispatchStarter) RouteDigest() Digest { return digest(152) }

func (starter *budgetDispatchStarter) Start(ctx context.Context, _ ClaimedDispatchStart) error {
	starter.mu.Lock()
	defer starter.mu.Unlock()
	starter.calls++
	if deadline, ok := ctx.Deadline(); ok {
		starter.remaining = time.Until(deadline)
	}
	return nil
}

func startWindowCase(t *testing.T, timeout time.Duration, clock *steppedClock) (*DispatchConsumer, *capturingDispatchClaimer, *budgetDispatchStarter, DispatchStartRequest) {
	t.Helper()
	now := time.Unix(1_900_300_000, 0).UTC()
	snapshot := baseSnapshot(now)
	snapshot.ActiveEffect = baseEffect(EffectPrepared)
	dispatch, err := mustCoordinator(t, newFakeStore(snapshot), nil).AdmitDispatch(context.Background(), baseDispatchRequest(now))
	if err != nil {
		t.Fatalf("AdmitDispatch() error = %v", err)
	}
	claimer, starter := &capturingDispatchClaimer{}, &budgetDispatchStarter{}
	consumer, err := NewDispatchConsumer(verifiedDispatchStartClaimer(t, claimer), map[EffectService]DispatchStarter{ServiceExecutor: starter}, timeout)
	if err != nil {
		t.Fatalf("NewDispatchConsumer() error = %v", err)
	}
	consumer.now = clock.now
	return consumer, claimer, starter, DispatchStartRequest{Authority: baseAuthority(now), Now: now, Dispatch: dispatch, CommandDigest: digest(145)}
}

// DispatchStartGrace assumes a claimed provider call ends within
// maximumDispatchStartTimeout of the permit deadline. A claim reply that takes
// the attempt past the deadline, or uses up that window, must not start it.
func TestStartExactAttemptDoesNotStartAClaimThatReturnedTooLate(t *testing.T) {
	t.Parallel()
	for name, latency := range map[string]func(DispatchStartRequest) time.Duration{
		"reply reaches the permit deadline": func(request DispatchStartRequest) time.Duration {
			return request.Dispatch.Deadline.Sub(request.Now)
		},
		"reply uses the whole start window": func(DispatchStartRequest) time.Duration { return maximumDispatchStartTimeout },
	} {
		t.Run(name, func(t *testing.T) {
			consumer, claimer, starter, request := startWindowCase(t, maximumDispatchStartTimeout, elapsedClock())
			if name == "reply uses the whole start window" {
				request.Dispatch.Deadline = request.Now.Add(time.Hour)
			}
			consumer.now = elapsedClock(latency(request)).now
			execution, err := consumer.StartExactAttempt(context.Background(), request)
			if !errors.Is(err, ErrDispatchStartExpired) || !execution.Claim.Fresh || execution.Outcome != DispatchStartOutcomeUnknown {
				t.Fatalf("StartExactAttempt() = %#v, %v; want an unstarted claimed attempt", execution, err)
			}
			if starter.calls != 0 || len(claimer.requests) != 1 {
				t.Fatalf("starter/claim calls = %d/%d, want 0/1", starter.calls, len(claimer.requests))
			}
		})
	}
}

func TestStartExactAttemptTakesClaimLatencyOutOfTheStarterBudget(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		timeout, toDeadline, latency, want time.Duration
	}{
		"latency shortens the window":   {timeout: maximumDispatchStartTimeout, toDeadline: time.Hour, latency: 4 * time.Minute, want: time.Minute},
		"configured timeout is shorter": {timeout: 30 * time.Second, toDeadline: time.Hour, latency: time.Minute, want: 30 * time.Second},
		"just before the deadline":      {timeout: maximumDispatchStartTimeout, toDeadline: time.Minute, latency: time.Minute - time.Millisecond, want: 4*time.Minute + time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			consumer, _, starter, request := startWindowCase(t, test.timeout, elapsedClock(test.latency))
			request.Dispatch.Deadline = request.Now.Add(test.toDeadline)
			execution, err := consumer.StartExactAttempt(context.Background(), request)
			if err != nil || execution.Outcome != DispatchStartOutcomeStarted || starter.calls != 1 {
				t.Fatalf("StartExactAttempt() = %#v, %v; starter calls %d", execution, err, starter.calls)
			}
			if starter.remaining > test.want || starter.remaining < test.want-10*time.Second {
				t.Fatalf("starter budget = %v, want just under %v", starter.remaining, test.want)
			}
		})
	}
}

// The workload dispatcher reads its request time before admission. The time
// admission took must reach the start request, or a slow admission hides how
// close the attempt is to its permit deadline.
func TestWorkloadDispatcherCarriesAdmissionLatencyIntoTheStartRequest(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_900_300_100, 0).UTC()
	snapshot := baseSnapshot(now)
	snapshot.ActiveEffect = baseEffect(EffectPrepared)
	coordinator := mustCoordinator(t, newFakeStore(snapshot), nil)
	claimer, starter := &capturingDispatchClaimer{}, &budgetDispatchStarter{}
	consumer, err := NewDispatchConsumer(verifiedDispatchStartClaimer(t, claimer), map[EffectService]DispatchStarter{ServiceExecutor: starter}, time.Second)
	if err != nil {
		t.Fatalf("NewDispatchConsumer() error = %v", err)
	}
	request := WorkloadDispatch{Dispatch: baseDispatchRequest(now), Authority: baseAuthority(now), Now: now, CommandDigest: digest(160)}
	toDeadline := request.Dispatch.Deadline.Sub(now)

	// Admission takes all but 1.5ms of the time to the deadline, the claim 2ms.
	// The start request carries whole milliseconds of the admission time.
	consumer.now = elapsedClock(toDeadline-1500*time.Microsecond, 0, 2*time.Millisecond).now
	dispatcher, err := NewWorkloadDispatcher(coordinator, consumer)
	if err != nil {
		t.Fatalf("NewWorkloadDispatcher() error = %v", err)
	}
	execution, err := dispatcher.Dispatch(context.Background(), request)
	if !errors.Is(err, ErrDispatchStartExpired) || starter.calls != 0 {
		t.Fatalf("Dispatch() = %#v, %v; starter calls %d; want an expired start", execution, err, starter.calls)
	}
	if len(claimer.requests) != 1 || !claimer.requests[0].Now.Equal(now.Add(toDeadline-2*time.Millisecond)) {
		t.Fatalf("start request time = %v, want %v", claimer.requests[0].Now, now.Add(toDeadline-2*time.Millisecond))
	}
}
