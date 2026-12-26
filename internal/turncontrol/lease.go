// Package turncontrol keeps an active turn's lease alive for as long as this
// host executes the turn, and relays an abort of a running turn to the Session
// state owner. The owner remains the only lease and abort authority: this
// package only asks it, and stops local execution as soon as it can no longer
// show that the lease it executes under is live.
package turncontrol

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	randv2 "math/rand/v2"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/stateappbroker"
	"github.com/hancomac/circulusd/internal/stateappclient"
)

var (
	ErrInvalidConfig  = errors.New("turncontrol: invalid configuration")
	ErrInvalidRequest = errors.New("turncontrol: invalid request")
	// ErrLeaseLost is the cause of a turn context cancelled because its lease
	// expired or a renewal was refused. It wraps the refusal or expiry reason.
	ErrLeaseLost = errors.New("turncontrol: turn lease lost")
	// ErrWallClockExceeded marks a lease that could not be renewed further
	// because it already reached the turn's wall-clock deadline.
	ErrWallClockExceeded = errors.New("turncontrol: turn reached its wall-clock deadline")
	// ErrTurnAborted is the cause of a turn context cancelled by StopTurn.
	ErrTurnAborted        = errors.New("turncontrol: turn abort requested")
	ErrTurnAlreadyRunning = errors.New("turncontrol: turn is already running on this host")
)

// LeaseRenewer is the owner-side renewal call; *stateappbroker.Store
// implements it.
type LeaseRenewer interface {
	RenewTurnLease(context.Context, stateappbroker.RenewTurnLeaseCommand) (stateappbroker.TurnLeaseRenewal, error)
}

// Clock abstracts time so lease scheduling is testable without sleeping. Now
// is the host wall clock; it is read once per turn, to place the owner's lease
// expiry on the host's timeline. Everything after that is scheduled on
// Monotonic, the time since a fixed origin, which a wall-clock step (a manual
// correction, an NTP jump) does not move.
type Clock interface {
	Now() time.Time
	Monotonic() time.Duration
	NewTimer(time.Duration) Timer
}

type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

type systemClock struct{}

// monotonicOrigin carries the runtime's monotonic reading, so time.Since on it
// is unaffected by wall-clock steps.
var monotonicOrigin = time.Now()

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) Monotonic() time.Duration { return time.Since(monotonicOrigin) }

func (systemClock) NewTimer(delay time.Duration) Timer { return systemTimer{time.NewTimer(delay)} }

type systemTimer struct{ timer *time.Timer }

func (timer systemTimer) C() <-chan time.Time { return timer.timer.C }

func (timer systemTimer) Stop() bool { return timer.timer.Stop() }

const (
	defaultRetryInterval = time.Second
	defaultRenewTimeout  = 10 * time.Second
)

type Config struct {
	Renewer LeaseRenewer
	// Clock defaults to the system clock.
	Clock Clock
	// Jitter returns a duration in [0, limit) that brings a renewal earlier.
	// It defaults to a uniform random value.
	Jitter func(limit time.Duration) time.Duration
	// RetryInterval separates attempts after a transient renewal failure. It
	// defaults to one second and never delays a retry past the lease expiry.
	RetryInterval time.Duration
	// RenewTimeout bounds one renewal call. A call that takes longer is
	// cancelled and retried with the same command, so one stalled call does
	// not use up the rest of the lease. It defaults to ten seconds.
	RenewTimeout time.Duration
}

// Lease is the lease an active turn executes under, as read from the owner's
// current turn snapshot (Generations is the full fence, ExpiresAt is
// TurnSnapshot.LeaseExpiresAt).
type Lease struct {
	TurnID      identity.ID
	Generations broker.Generations
	ExpiresAt   time.Time
}

// Runner executes turns under their leases. It renews each lease while its
// turn runs and cancels the turn's context once the lease cannot be kept.
type Runner struct {
	renewer       LeaseRenewer
	clock         Clock
	jitter        func(time.Duration) time.Duration
	retryInterval time.Duration
	renewTimeout  time.Duration

	mu      sync.Mutex
	running map[identity.ID]*runningTurn
}

type runningTurn struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
}

func NewRunner(config Config) (*Runner, error) {
	if isNil(config.Renewer) || config.RetryInterval < 0 || config.RenewTimeout < 0 {
		return nil, ErrInvalidConfig
	}
	runner := &Runner{renewer: config.Renewer, clock: config.Clock, jitter: config.Jitter, retryInterval: config.RetryInterval, renewTimeout: config.RenewTimeout, running: map[identity.ID]*runningTurn{}}
	if isNil(runner.clock) {
		runner.clock = systemClock{}
	}
	if runner.jitter == nil {
		runner.jitter = func(limit time.Duration) time.Duration {
			if limit <= 0 {
				return 0
			}
			return time.Duration(randv2.Int64N(int64(limit)))
		}
	}
	if runner.retryInterval == 0 {
		runner.retryInterval = defaultRetryInterval
	}
	if runner.renewTimeout == 0 {
		runner.renewTimeout = defaultRenewTimeout
	}
	return runner, nil
}

// Run executes run for the lifetime of an active turn. The lease is renewed
// when about a third of its remaining time is left; renewal stops when run
// returns. When the lease expires, reaches its wall-clock deadline, or a
// renewal is refused (stale fence, turn no longer active, deadline), the
// context given to run is cancelled with a cause wrapping ErrLeaseLost and Run
// returns that cause: execution never continues without a live lease. run
// must stop the runtime (for example abort the engine step) when its context
// is cancelled. A nil result from run is returned as nil, since everything it
// committed was fenced by the owner.
func (runner *Runner) Run(ctx context.Context, lease Lease, run func(context.Context) error) error {
	if runner == nil || runner.running == nil || ctx == nil || run == nil || lease.TurnID.Kind() != identity.Turn || lease.ExpiresAt.IsZero() {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Take the only wall-clock sample at admission. A clock correction
	// before the renewal goroutine starts must not extend this lease.
	start, wallStart := runner.clock.Monotonic(), runner.clock.Now()
	if !wallStart.Before(lease.ExpiresAt) {
		return fmt.Errorf("%w: %w", ErrLeaseLost, broker.ErrLeaseExpired)
	}
	nonce, err := newNonce()
	if err != nil {
		return err
	}
	turnCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	turn := &runningTurn{cancel: cancel, done: make(chan struct{})}
	runner.mu.Lock()
	if _, exists := runner.running[lease.TurnID]; exists {
		runner.mu.Unlock()
		return ErrTurnAlreadyRunning
	}
	runner.running[lease.TurnID] = turn
	runner.mu.Unlock()
	defer func() {
		runner.mu.Lock()
		delete(runner.running, lease.TurnID)
		runner.mu.Unlock()
		close(turn.done)
	}()

	if cause := context.Cause(turnCtx); cause != nil {
		return cause
	}
	if runner.clock.Monotonic()-start >= lease.ExpiresAt.Sub(wallStart) {
		return fmt.Errorf("%w: %w", ErrLeaseLost, broker.ErrLeaseExpired)
	}
	keepCtx, stopKeeping := context.WithCancel(turnCtx)
	kept := make(chan struct{})
	go func() {
		defer close(kept)
		runner.keep(keepCtx, lease, nonce, cancel, wallStart, start)
	}()
	runErr := run(turnCtx)
	stopKeeping()
	<-kept
	if runErr == nil {
		return nil
	}
	if cause := context.Cause(turnCtx); ctx.Err() == nil && (errors.Is(cause, ErrLeaseLost) || errors.Is(cause, ErrTurnAborted)) {
		return cause
	}
	return runErr
}

// StopTurn cancels the turn's local execution with ErrTurnAborted and waits
// until its run function has returned. A turn that is not running here is
// already stopped, so StopTurn is idempotent.
func (runner *Runner) StopTurn(ctx context.Context, turnID identity.ID) error {
	if runner == nil || runner.running == nil || ctx == nil || turnID.Kind() != identity.Turn {
		return ErrInvalidRequest
	}
	runner.mu.Lock()
	turn := runner.running[turnID]
	runner.mu.Unlock()
	if turn == nil {
		return nil
	}
	turn.cancel(ErrTurnAborted)
	select {
	case <-turn.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type renewalResult struct {
	renewal stateappbroker.TurnLeaseRenewal
	err     error
}

// keep renews the lease until ctx ends, and calls lost once the lease can no
// longer be kept. Only one renewal is in flight; it is awaited before return.
//
// The owner's lease expiry is an instant on the owner's clock. It is placed on
// the host's monotonic timeline once, from the host wall clock at the start of
// the turn. Every renewal then moves that local expiry by exactly as much as
// the owner moved its own, so a later step of the host wall clock neither
// delays a renewal past the owner's expiry nor ends a live lease early.
func (runner *Runner) keep(ctx context.Context, lease Lease, nonce string, lost context.CancelCauseFunc, wallStart time.Time, start time.Duration) {
	ownerExpiresAt := lease.ExpiresAt
	// Measure all offsets from admission, including time spent scheduling keep.
	expiry := ownerExpiresAt.Sub(wallStart)
	elapsed := func() time.Duration { return runner.clock.Monotonic() - start }
	var wallClockDeadline time.Time
	expire := func() {
		reason := broker.ErrLeaseExpired
		if !wallClockDeadline.IsZero() && !ownerExpiresAt.Before(wallClockDeadline) {
			reason = ErrWallClockExceeded
		}
		lost(fmt.Errorf("%w: %w", ErrLeaseLost, reason))
	}
	remaining := expiry - elapsed()
	if remaining <= 0 {
		expire()
		return
	}
	expiryTimer := runner.clock.NewTimer(remaining)
	renew := runner.clock.NewTimer(runner.renewDelayFor(remaining))
	results := make(chan renewalResult, 1)
	inFlight := false
	// The renewal call in flight, bounded by its own timeout.
	var callCtx context.Context
	var cancelCall context.CancelFunc
	defer func() {
		expiryTimer.Stop()
		if renew != nil {
			renew.Stop()
		}
		if cancelCall != nil {
			cancelCall()
		}
		if inFlight {
			<-results
		}
	}()
	var sequence uint64
	// A retry after a transient failure resends the exact command, so a renewal
	// that committed before its reply was lost replays instead of conflicting.
	var pending *stateappbroker.RenewTurnLeaseCommand
	for {
		var renewC <-chan time.Time
		if renew != nil {
			renewC = renew.C()
		}
		select {
		case <-ctx.Done():
			return
		case <-expiryTimer.C():
			expire()
			return
		case <-renewC:
			renew = nil
			if ctx.Err() != nil {
				return
			}
			now := elapsed()
			if now >= expiry {
				expire()
				return
			}
			if pending == nil {
				sequence++
				pending = &stateappbroker.RenewTurnLeaseCommand{
					TurnID: lease.TurnID, Generations: lease.Generations,
					OperationKey: "turn-lease-renew:" + nonce + ":" + strconv.FormatUint(sequence, 10),
					// The wall clock as read at the start of the turn plus the
					// time since: consistent with the lease placement above.
					Now: wallStart.Add(now).Truncate(time.Millisecond),
				}
			}
			command := *pending
			// The call timeout guards I/O, so it runs on real time whatever
			// Clock schedules the lease.
			call, cancel := context.WithTimeout(ctx, runner.renewTimeout)
			callCtx, cancelCall = call, cancel
			inFlight = true
			go func() {
				renewal, err := runner.renewer.RenewTurnLease(call, command)
				results <- renewalResult{renewal: renewal, err: err}
			}()
		case result := <-results:
			inFlight = false
			// A call that ran into its own timeout says nothing about the
			// lease: the same command is sent again.
			callTimedOut := errors.Is(callCtx.Err(), context.DeadlineExceeded)
			cancelCall()
			callCtx, cancelCall = nil, nil
			if ctx.Err() != nil {
				return
			}
			now := elapsed()
			// select may deliver a reply before an already due expiry timer.
			// A late acknowledgement cannot restore continuous ownership.
			if now >= expiry {
				expire()
				return
			}
			if result.err != nil {
				if !callTimedOut && !retryableRenewal(result.err) {
					lost(fmt.Errorf("%w: %w", ErrLeaseLost, result.err))
					return
				}
				delay := runner.retryInterval
				if remaining := expiry - now; delay >= remaining {
					delay = remaining / 2
				}
				renew = runner.clock.NewTimer(delay)
				continue
			}
			pending = nil
			renewal := result.renewal
			if !renewal.Durable || renewal.EventSequence == 0 || renewal.TurnID != lease.TurnID ||
				renewal.Generations != lease.Generations || renewal.LeaseExpiresAt.IsZero() ||
				renewal.LeaseExpiresAt.After(renewal.WallClockDeadline) || renewal.WallClockDeadline.Before(ownerExpiresAt) ||
				(!wallClockDeadline.IsZero() && !renewal.WallClockDeadline.Equal(wallClockDeadline)) {
				lost(fmt.Errorf("%w: %w", ErrLeaseLost, broker.ErrFenceMismatch))
				return
			}
			wallClockDeadline = renewal.WallClockDeadline
			// The owner never shortens a lease; an older receipt cannot either.
			if renewal.LeaseExpiresAt.After(ownerExpiresAt) {
				ownerExpiresAt = renewal.LeaseExpiresAt
				expiry = ownerExpiresAt.Sub(wallStart)
				expiryTimer.Stop()
				expiryTimer = runner.clock.NewTimer(expiry - now)
			}
			// A lease at its wall-clock deadline cannot be extended; the expiry
			// timer ends the turn there.
			if ownerExpiresAt.Before(wallClockDeadline) {
				renew = runner.clock.NewTimer(runner.renewDelayFor(expiry - now))
			}
		}
	}
}

// renewDelay schedules a renewal when a third of the remaining lease is left,
// brought earlier by up to a sixth of it so hosts do not renew in lockstep.
func (runner *Runner) renewDelay(now, expiresAt time.Time) time.Duration {
	return runner.renewDelayFor(expiresAt.Sub(now))
}

func (runner *Runner) renewDelayFor(remaining time.Duration) time.Duration {
	if remaining <= 0 {
		return 0
	}
	delay := remaining - remaining/3
	if jitter := runner.jitter(remaining / 6); jitter > 0 && jitter < remaining/6 {
		delay -= jitter
	}
	return delay
}

// retryableRenewal reports failures that say nothing about the lease itself.
// Every refusal by the owner (stale fence, inactive turn, expired lease,
// wall-clock deadline) and every invalid receipt is terminal.
func retryableRenewal(err error) bool {
	var remote *stateappclient.RemoteError
	return errors.Is(err, stateappclient.ErrTransport) || errors.Is(err, broker.ErrDurabilityBarrier) ||
		errors.As(err, &remote) && remote.Code == "INTERNAL_ERROR"
}

func newNonce() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes[:]), nil
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	}
	return false
}

var (
	_ LeaseRenewer = (*stateappbroker.Store)(nil)
	_ Clock        = systemClock{}
)
