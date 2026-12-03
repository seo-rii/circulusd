package turncontrol

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/stateappbroker"
	"github.com/hancomac/circulusd/internal/stateappclient"
)

const (
	testTTL       = 5 * time.Minute
	testWallClock = 2 * time.Hour
	waitLimit     = 10 * time.Second
)

var testFence = broker.Generations{TurnLease: 3, Placement: 4, Sandbox: 5, Authorization: 7}

func testID(t *testing.T, kind identity.Kind, letter string) identity.ID {
	t.Helper()
	id, err := identity.Parse(kind, string(kind)+"_"+letter+strings.Repeat("A", 25))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// fakeClock fires timers only when the test advances it, so every schedule is
// observed exactly without sleeping. Like a real host it has a wall clock,
// which StepWall moves on its own, and a monotonic clock that only Advance
// moves and that timers run on.
type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	mono    time.Duration
	timers  map[*fakeTimer]struct{}
	changed chan struct{}
}

type fakeTimer struct {
	clock *fakeClock
	at    time.Duration
	ch    chan time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.UnixMilli(1_900_000_000_000), mono: time.Hour, timers: map[*fakeTimer]struct{}{}, changed: make(chan struct{}, 1)}
}

func (clock *fakeClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *fakeClock) Monotonic() time.Duration {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.mono
}

func (clock *fakeClock) NewTimer(delay time.Duration) Timer {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	timer := &fakeTimer{clock: clock, at: clock.mono + delay, ch: make(chan time.Time, 1)}
	if delay <= 0 {
		timer.ch <- clock.now
	} else {
		clock.timers[timer] = struct{}{}
	}
	clock.notify()
	return timer
}

func (timer *fakeTimer) C() <-chan time.Time { return timer.ch }

func (timer *fakeTimer) Stop() bool {
	timer.clock.mu.Lock()
	defer timer.clock.mu.Unlock()
	_, pending := timer.clock.timers[timer]
	delete(timer.clock.timers, timer)
	timer.clock.notify()
	return pending
}

func (clock *fakeClock) notify() {
	select {
	case clock.changed <- struct{}{}:
	default:
	}
}

func (clock *fakeClock) Advance(delay time.Duration) {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	clock.now = clock.now.Add(delay)
	clock.mono += delay
	for timer := range clock.timers {
		if timer.at <= clock.mono {
			delete(clock.timers, timer)
			timer.ch <- clock.now
		}
	}
	clock.notify()
}

// StepWall moves only the wall clock, as an operator correction or an NTP
// step does. No time passes and no timer fires.
func (clock *fakeClock) StepWall(step time.Duration) {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	clock.now = clock.now.Add(step)
}

// pending returns the pending timer deadlines as offsets from now.
func (clock *fakeClock) pending() []time.Duration {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	var offsets []time.Duration
	for timer := range clock.timers {
		offsets = append(offsets, timer.at-clock.mono)
	}
	return offsets
}

// waitPending waits until exactly count timers are pending and returns the
// smallest offset among them.
func (clock *fakeClock) waitPending(t *testing.T, count int) time.Duration {
	t.Helper()
	return clock.waitUntil(t, func(pending int, _ time.Duration) bool { return pending == count })
}

func (clock *fakeClock) waitUntil(t *testing.T, ready func(pending int, smallest time.Duration) bool) time.Duration {
	t.Helper()
	limit := time.After(waitLimit)
	for {
		offsets := clock.pending()
		smallest := time.Duration(0)
		for index, offset := range offsets {
			if index == 0 || offset < smallest {
				smallest = offset
			}
		}
		if ready(len(offsets), smallest) {
			return smallest
		}
		select {
		case <-clock.changed:
		case <-limit:
			t.Fatalf("pending timers = %v", offsets)
		}
	}
}

type renewCall struct {
	command stateappbroker.RenewTurnLeaseCommand
	reply   chan renewalResult
}

// fakeRenewer hands every call to the test, which answers it explicitly.
type fakeRenewer struct {
	calls chan renewCall
}

func newFakeRenewer() *fakeRenewer { return &fakeRenewer{calls: make(chan renewCall, 16)} }

func (renewer *fakeRenewer) RenewTurnLease(ctx context.Context, command stateappbroker.RenewTurnLeaseCommand) (stateappbroker.TurnLeaseRenewal, error) {
	call := renewCall{command: command, reply: make(chan renewalResult, 1)}
	renewer.calls <- call
	select {
	case result := <-call.reply:
		return result.renewal, result.err
	case <-ctx.Done():
		return stateappbroker.TurnLeaseRenewal{}, ctx.Err()
	}
}

func (renewer *fakeRenewer) next(t *testing.T) renewCall {
	t.Helper()
	select {
	case call := <-renewer.calls:
		return call
	case <-time.After(waitLimit):
		t.Fatal("lease was not renewed")
		return renewCall{}
	}
}

func (renewer *fakeRenewer) none(t *testing.T) {
	t.Helper()
	select {
	case call := <-renewer.calls:
		t.Fatalf("unexpected renewal %+v", call.command)
	default:
	}
}

func renewal(turn identity.ID, expiresAt, deadline time.Time) stateappbroker.TurnLeaseRenewal {
	return stateappbroker.TurnLeaseRenewal{TurnID: turn, Generations: testFence, LeaseExpiresAt: expiresAt, WallClockDeadline: deadline, EventSequence: 9, Durable: true}
}

type turnHarness struct {
	clock   *fakeClock
	renewer *fakeRenewer
	runner  *Runner
	turn    identity.ID
	start   time.Time
	turnCtx chan context.Context
	finish  chan error
	result  chan error
}

func startTurn(t *testing.T) *turnHarness {
	t.Helper()
	// The renewal call timeout is longer than any turn here, so only the tests
	// that set their own see it.
	return startTurnWithRenewTimeout(t, 2*testWallClock)
}

func startTurnWithRenewTimeout(t *testing.T, renewTimeout time.Duration) *turnHarness {
	t.Helper()
	clock, renewer := newFakeClock(), newFakeRenewer()
	runner, err := NewRunner(Config{Renewer: renewer, Clock: clock, Jitter: func(time.Duration) time.Duration { return 0 }, RetryInterval: 10 * time.Second, RenewTimeout: renewTimeout})
	if err != nil {
		t.Fatal(err)
	}
	harness := &turnHarness{clock: clock, renewer: renewer, runner: runner, turn: testID(t, identity.Turn, "A"), start: clock.Now(),
		turnCtx: make(chan context.Context, 1), finish: make(chan error, 1), result: make(chan error, 1)}
	lease := Lease{TurnID: harness.turn, Generations: testFence, ExpiresAt: harness.start.Add(testTTL)}
	go func() {
		harness.result <- runner.Run(context.Background(), lease, func(ctx context.Context) error {
			harness.turnCtx <- ctx
			select {
			case err := <-harness.finish:
				return err
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	t.Cleanup(func() {
		select {
		case harness.finish <- nil:
		default:
		}
	})
	return harness
}

func (harness *turnHarness) ctx(t *testing.T) context.Context {
	t.Helper()
	select {
	case ctx := <-harness.turnCtx:
		harness.turnCtx <- ctx
		return ctx
	case <-time.After(waitLimit):
		t.Fatal("turn did not start")
		return nil
	}
}

func (harness *turnHarness) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-harness.result:
		return err
	case <-time.After(waitLimit):
		t.Fatal("turn did not return")
		return nil
	}
}

// renewOnce fires the next scheduled renewal and lets the owner extend the
// lease by one TTL from its current time.
func (harness *turnHarness) renewOnce(t *testing.T) renewCall {
	t.Helper()
	delay := harness.clock.waitPending(t, 2)
	harness.clock.Advance(delay)
	call := harness.renewer.next(t)
	now := harness.clock.Now()
	call.reply <- renewalResult{renewal: renewal(harness.turn, now.Add(testTTL), harness.start.Add(testWallClock))}
	return call
}

func TestRunRenewsTheLeaseBeforeExpiryForATurnLongerThanItsTTL(t *testing.T) {
	harness := startTurn(t)
	ctx := harness.ctx(t)
	expiresAt := harness.start.Add(testTTL)
	keys := map[string]bool{}
	for range 6 {
		delay := harness.clock.waitPending(t, 2)
		// Renew with a third of the remaining lease left.
		if remaining := expiresAt.Sub(harness.clock.Now()); delay != remaining-remaining/3 {
			t.Fatalf("renewal delay = %v with %v remaining", delay, remaining)
		}
		call := harness.renewOnce(t)
		if !call.command.Now.Before(expiresAt) || call.command.TurnID != harness.turn || call.command.Generations != testFence || keys[call.command.OperationKey] {
			t.Fatalf("renewal command = %+v, lease expires at %v", call.command, expiresAt)
		}
		keys[call.command.OperationKey] = true
		expiresAt = call.command.Now.Add(testTTL)
		if ctx.Err() != nil {
			t.Fatalf("turn cancelled while its lease was live: %v", context.Cause(ctx))
		}
	}
	if elapsed := harness.clock.Now().Sub(harness.start); elapsed <= testTTL {
		t.Fatalf("turn ran %v, want longer than the lease TTL", elapsed)
	}
	harness.finish <- nil
	if err := harness.wait(t); err != nil {
		t.Fatalf("Run = %v", err)
	}
}

func TestRunStopsRenewingWhenTheTurnEnds(t *testing.T) {
	harness := startTurn(t)
	harness.ctx(t)
	harness.renewOnce(t)
	harness.clock.waitPending(t, 2)
	harness.finish <- nil
	if err := harness.wait(t); err != nil {
		t.Fatalf("Run = %v", err)
	}
	if pending := harness.clock.pending(); len(pending) != 0 {
		t.Fatalf("timers left after the turn ended: %v", pending)
	}
	harness.clock.Advance(testWallClock)
	harness.renewer.none(t)
	if err := harness.runner.StopTurn(context.Background(), harness.turn); err != nil {
		t.Fatalf("StopTurn after the turn ended = %v", err)
	}
}

func TestRunWaitsForAnInFlightRenewalWhenTheTurnEnds(t *testing.T) {
	harness := startTurn(t)
	harness.ctx(t)
	harness.clock.Advance(harness.clock.waitPending(t, 2))
	harness.renewer.next(t) // never answered: only cancellation ends it
	harness.finish <- nil
	if err := harness.wait(t); err != nil {
		t.Fatalf("Run = %v", err)
	}
	harness.renewer.none(t)
}

func TestRunFailsTheTurnClosedWhenRenewalIsRefused(t *testing.T) {
	remote := &stateappclient.RemoteError{Code: "NOT_FOUND"}
	for name, refusal := range map[string]error{
		"stale fence":          broker.ErrStaleGeneration,
		"fence mismatch":       broker.ErrFenceMismatch,
		"wall-clock deadline":  broker.ErrInvalidEffectState,
		"lease expired":        broker.ErrLeaseExpired,
		"turn no longer found": remote,
		"invalid receipt":      stateappclient.ErrInvalidResponse,
	} {
		t.Run(name, func(t *testing.T) {
			harness := startTurn(t)
			ctx := harness.ctx(t)
			harness.clock.Advance(harness.clock.waitPending(t, 2))
			harness.renewer.next(t).reply <- renewalResult{err: refusal}
			err := harness.wait(t)
			if !errors.Is(err, ErrLeaseLost) || !errors.Is(err, refusal) || !errors.Is(context.Cause(ctx), ErrLeaseLost) {
				t.Fatalf("Run = %v, cause = %v", err, context.Cause(ctx))
			}
			// The refusal ends the turn at once, before its lease would expire.
			if harness.clock.Now().Sub(harness.start) >= testTTL {
				t.Fatal("turn kept running after the refusal")
			}
			harness.clock.Advance(testWallClock)
			harness.renewer.none(t)
		})
	}
}

func TestRunRejectsARenewalReceiptForAnotherFence(t *testing.T) {
	harness := startTurn(t)
	harness.ctx(t)
	harness.clock.Advance(harness.clock.waitPending(t, 2))
	receipt := renewal(harness.turn, harness.clock.Now().Add(testTTL), harness.start.Add(testWallClock))
	receipt.Generations.TurnLease++
	harness.renewer.next(t).reply <- renewalResult{renewal: receipt}
	if err := harness.wait(t); !errors.Is(err, ErrLeaseLost) || !errors.Is(err, broker.ErrFenceMismatch) {
		t.Fatalf("Run = %v", err)
	}
}

func TestRunEndsTheTurnWhenItsLeaseReachesTheWallClockDeadline(t *testing.T) {
	harness := startTurn(t)
	ctx := harness.ctx(t)
	harness.clock.Advance(harness.clock.waitPending(t, 2))
	call := harness.renewer.next(t)
	deadline := harness.clock.Now().Add(3 * time.Minute)
	call.reply <- renewalResult{renewal: renewal(harness.turn, deadline, deadline)}
	// Only the expiry remains: no renewal can extend past the deadline.
	harness.clock.waitUntil(t, func(pending int, until time.Duration) bool { return pending == 1 && until == 3*time.Minute })
	harness.clock.Advance(3*time.Minute - time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("turn cancelled before its lease expired")
	}
	harness.clock.Advance(time.Millisecond)
	if err := harness.wait(t); !errors.Is(err, ErrLeaseLost) || !errors.Is(err, ErrWallClockExceeded) {
		t.Fatalf("Run = %v", err)
	}
	harness.renewer.none(t)
}

func TestRunRetriesTransientFailuresWithTheSameCommandUntilTheLeaseExpires(t *testing.T) {
	harness := startTurn(t)
	ctx := harness.ctx(t)
	harness.clock.Advance(harness.clock.waitPending(t, 2))
	first := harness.renewer.next(t)
	first.reply <- renewalResult{err: stateappclient.ErrTransport}
	if retry := harness.clock.waitPending(t, 2); retry != 10*time.Second {
		t.Fatalf("retry in %v", retry)
	}
	harness.clock.Advance(10 * time.Second)
	second := harness.renewer.next(t)
	if second.command != first.command {
		t.Fatalf("retry command = %+v, want the exact first command %+v", second.command, first.command)
	}
	// The owner never answers; the lease must still end the turn on time.
	expiresAt := harness.start.Add(testTTL)
	harness.clock.Advance(expiresAt.Sub(harness.clock.Now()) - time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("turn cancelled before its lease expired")
	}
	harness.clock.Advance(time.Millisecond)
	if err := harness.wait(t); !errors.Is(err, ErrLeaseLost) || !errors.Is(err, broker.ErrLeaseExpired) {
		t.Fatalf("Run = %v", err)
	}
	harness.renewer.none(t)
}

func TestRunRetryRecoversAndTheNextRenewalUsesANewKey(t *testing.T) {
	harness := startTurn(t)
	harness.ctx(t)
	harness.clock.Advance(harness.clock.waitPending(t, 2))
	first := harness.renewer.next(t)
	first.reply <- renewalResult{err: broker.ErrDurabilityBarrier}
	harness.clock.Advance(harness.clock.waitPending(t, 2))
	retry := harness.renewer.next(t)
	retry.reply <- renewalResult{renewal: renewal(harness.turn, harness.clock.Now().Add(testTTL), harness.start.Add(testWallClock))}
	next := harness.renewOnce(t)
	if retry.command != first.command || next.command.OperationKey == first.command.OperationKey {
		t.Fatalf("keys: first %q retry %q next %q", first.command.OperationKey, retry.command.OperationKey, next.command.OperationKey)
	}
	harness.finish <- nil
	if err := harness.wait(t); err != nil {
		t.Fatalf("Run = %v", err)
	}
}

func TestRunAppliesJitterOnlyToBringRenewalEarlier(t *testing.T) {
	clock := newFakeClock()
	var limits []time.Duration
	runner, err := NewRunner(Config{Renewer: newFakeRenewer(), Clock: clock, Jitter: func(limit time.Duration) time.Duration {
		limits = append(limits, limit)
		return limit / 2
	}})
	if err != nil {
		t.Fatal(err)
	}
	now := clock.Now()
	if delay := runner.renewDelay(now, now.Add(6*time.Minute)); delay != 4*time.Minute-30*time.Second || limits[0] != time.Minute {
		t.Fatalf("delay = %v, jitter limit = %v", delay, limits)
	}
	runner.jitter = func(limit time.Duration) time.Duration { return limit * 10 }
	if delay := runner.renewDelay(now, now.Add(6*time.Minute)); delay != 4*time.Minute {
		t.Fatalf("out-of-range jitter delay = %v", delay)
	}
}

func TestRunRefusesAnExpiredLeaseAndADuplicateTurn(t *testing.T) {
	harness := startTurn(t)
	harness.ctx(t)
	called := false
	err := harness.runner.Run(context.Background(), Lease{TurnID: harness.turn, Generations: testFence, ExpiresAt: harness.start.Add(testTTL)}, func(context.Context) error {
		called = true
		return nil
	})
	if !errors.Is(err, ErrTurnAlreadyRunning) || called {
		t.Fatalf("duplicate Run = %v, called = %v", err, called)
	}
	other := testID(t, identity.Turn, "B")
	err = harness.runner.Run(context.Background(), Lease{TurnID: other, Generations: testFence, ExpiresAt: harness.clock.Now()}, func(context.Context) error {
		called = true
		return nil
	})
	if !errors.Is(err, ErrLeaseLost) || !errors.Is(err, broker.ErrLeaseExpired) || called {
		t.Fatalf("expired Run = %v, called = %v", err, called)
	}
	if _, err := NewRunner(Config{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewRunner without renewer = %v", err)
	}
	if _, err := NewRunner(Config{Renewer: (*stateappbroker.Store)(nil)}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewRunner with nil store = %v", err)
	}
}

func TestStopTurnCancelsTheRunAndWaitsForIt(t *testing.T) {
	harness := startTurn(t)
	ctx := harness.ctx(t)
	if err := harness.runner.StopTurn(context.Background(), harness.turn); err != nil {
		t.Fatalf("StopTurn = %v", err)
	}
	// StopTurn returned only after Run unregistered the turn.
	if err := harness.wait(t); !errors.Is(err, ErrTurnAborted) || !errors.Is(context.Cause(ctx), ErrTurnAborted) {
		t.Fatalf("Run = %v, cause = %v", err, context.Cause(ctx))
	}
	harness.renewer.none(t)
}

// ownerNow is the owner's clock: it started in step with the host and, unlike
// the host wall clock, is not moved by StepWall.
func (harness *turnHarness) ownerNow() time.Time {
	return harness.start.Add(harness.clock.Monotonic() - time.Hour)
}

// The owner's lease expiry is placed on the host timeline once. A later step
// of the host wall clock, in either direction, must not move the schedule: a
// backward step used to delay the next renewal past the owner's expiry, and a
// forward step used to end the turn as if its fresh lease had expired.
func TestRunKeepsItsScheduleAcrossAHostWallClockStep(t *testing.T) {
	for name, step := range map[string]time.Duration{"backward": -time.Hour, "forward": time.Hour} {
		t.Run(name, func(t *testing.T) {
			harness := startTurn(t)
			ctx := harness.ctx(t)
			harness.clock.Advance(harness.clock.waitPending(t, 2))
			call := harness.renewer.next(t)
			sent := harness.ownerNow()
			if !call.command.Now.Equal(sent) {
				t.Fatalf("renewal time = %v, want %v", call.command.Now, sent)
			}
			// The wall clock is stepped while the renewal is in flight.
			harness.clock.StepWall(step)
			call.reply <- renewalResult{renewal: renewal(harness.turn, harness.ownerNow().Add(testTTL), harness.start.Add(testWallClock))}

			// Renewal and expiry are re-armed from the owner's new expiry.
			if delay := harness.clock.waitPending(t, 2); delay != testTTL-testTTL/3 {
				t.Fatalf("next renewal in %v after a %v wall-clock step, want %v", delay, step, testTTL-testTTL/3)
			}
			harness.clock.Advance(testTTL - testTTL/3)
			next := harness.renewer.next(t)
			// The renewal time follows elapsed time, not the stepped wall
			// clock, so it is never ahead of an owner the host agreed with.
			if !next.command.Now.Equal(harness.ownerNow()) || ctx.Err() != nil {
				t.Fatalf("renewal time = %v, want %v; turn cause %v", next.command.Now, harness.ownerNow(), context.Cause(ctx))
			}
			// Left unanswered, the lease ends exactly when the owner's does.
			harness.clock.Advance(testTTL/3 - time.Millisecond)
			if ctx.Err() != nil {
				t.Fatal("turn cancelled before its lease expired")
			}
			harness.clock.Advance(time.Millisecond)
			if err := harness.wait(t); !errors.Is(err, ErrLeaseLost) || !errors.Is(err, broker.ErrLeaseExpired) {
				t.Fatalf("Run = %v", err)
			}
		})
	}
}

// One stalled renewal call must not use up the rest of the lease: it is
// cancelled at its own timeout and the same command is sent again.
func TestRunRetriesARenewalCallThatExceedsItsTimeout(t *testing.T) {
	harness := startTurnWithRenewTimeout(t, 20*time.Millisecond)
	ctx := harness.ctx(t)
	harness.clock.Advance(harness.clock.waitPending(t, 2))
	stalled := harness.renewer.next(t) // never answered
	// The call ends by its timeout; the retry is scheduled like any transient failure.
	if retry := harness.clock.waitPending(t, 2); retry != 10*time.Second {
		t.Fatalf("retry in %v", retry)
	}
	if ctx.Err() != nil {
		t.Fatalf("turn cancelled by a stalled renewal call: %v", context.Cause(ctx))
	}
	harness.clock.Advance(10 * time.Second)
	retry := harness.renewer.next(t)
	if retry.command != stalled.command {
		t.Fatalf("retry command = %+v, want the exact stalled command %+v", retry.command, stalled.command)
	}
	retry.reply <- renewalResult{renewal: renewal(harness.turn, harness.clock.Now().Add(testTTL), harness.start.Add(testWallClock))}
	if delay := harness.clock.waitPending(t, 2); delay != testTTL-testTTL/3 {
		t.Fatalf("next renewal in %v", delay)
	}
	harness.finish <- nil
	if err := harness.wait(t); err != nil {
		t.Fatalf("Run = %v", err)
	}
	if _, err := NewRunner(Config{Renewer: newFakeRenewer(), RenewTimeout: -time.Second}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewRunner with a negative renewal timeout = %v", err)
	}
}
