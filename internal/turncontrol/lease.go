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

// Clock abstracts time so lease scheduling is testable without sleeping.
type Clock interface {
	Now() time.Time
	NewTimer(time.Duration) Timer
}

type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) NewTimer(delay time.Duration) Timer { return systemTimer{time.NewTimer(delay)} }

type systemTimer struct{ timer *time.Timer }

func (timer systemTimer) C() <-chan time.Time { return timer.timer.C }

func (timer systemTimer) Stop() bool { return timer.timer.Stop() }

const defaultRetryInterval = time.Second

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

	mu      sync.Mutex
	running map[identity.ID]*runningTurn
}

type runningTurn struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
}

func NewRunner(config Config) (*Runner, error) {
	if isNil(config.Renewer) || config.RetryInterval < 0 {
		return nil, ErrInvalidConfig
	}
	runner := &Runner{renewer: config.Renewer, clock: config.Clock, jitter: config.Jitter, retryInterval: config.RetryInterval, running: map[identity.ID]*runningTurn{}}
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
	if !runner.clock.Now().Before(lease.ExpiresAt) {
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

	keepCtx, stopKeeping := context.WithCancel(turnCtx)
	kept := make(chan struct{})
	go func() {
		defer close(kept)
		runner.keep(keepCtx, lease, nonce, cancel)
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
func (runner *Runner) keep(ctx context.Context, lease Lease, nonce string, lost context.CancelCauseFunc) {
	now := runner.clock.Now()
	expiresAt := lease.ExpiresAt
	var wallClockDeadline time.Time
	expiry := runner.clock.NewTimer(expiresAt.Sub(now))
	renew := runner.clock.NewTimer(runner.renewDelay(now, expiresAt))
	callCtx, cancelCall := context.WithCancel(ctx)
	results := make(chan renewalResult, 1)
	inFlight := false
	defer func() {
		expiry.Stop()
		if renew != nil {
			renew.Stop()
		}
		cancelCall()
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
		case <-expiry.C():
			reason := broker.ErrLeaseExpired
			if !wallClockDeadline.IsZero() && !expiresAt.Before(wallClockDeadline) {
				reason = ErrWallClockExceeded
			}
			lost(fmt.Errorf("%w: %w", ErrLeaseLost, reason))
			return
		case <-renewC:
			renew = nil
			if pending == nil {
				sequence++
				pending = &stateappbroker.RenewTurnLeaseCommand{
					TurnID: lease.TurnID, Generations: lease.Generations,
					OperationKey: "turn-lease-renew:" + nonce + ":" + strconv.FormatUint(sequence, 10),
					Now:          runner.clock.Now().Truncate(time.Millisecond),
				}
			}
			command := *pending
			inFlight = true
			go func() {
				renewal, err := runner.renewer.RenewTurnLease(callCtx, command)
				results <- renewalResult{renewal: renewal, err: err}
			}()
		case result := <-results:
			inFlight = false
			if ctx.Err() != nil {
				return
			}
			now := runner.clock.Now()
			if result.err != nil {
				if !retryableRenewal(result.err) {
					lost(fmt.Errorf("%w: %w", ErrLeaseLost, result.err))
					return
				}
				delay := runner.retryInterval
				if remaining := expiresAt.Sub(now); delay >= remaining {
					delay = remaining / 2
				}
				renew = runner.clock.NewTimer(delay)
				continue
			}
			pending = nil
			renewal := result.renewal
			if renewal.TurnID != lease.TurnID || renewal.Generations != lease.Generations || !renewal.LeaseExpiresAt.After(now) || renewal.LeaseExpiresAt.After(renewal.WallClockDeadline) {
				lost(fmt.Errorf("%w: %w", ErrLeaseLost, broker.ErrFenceMismatch))
				return
			}
			wallClockDeadline = renewal.WallClockDeadline
			// The owner never shortens a lease; an older receipt cannot either.
			if renewal.LeaseExpiresAt.After(expiresAt) {
				expiresAt = renewal.LeaseExpiresAt
				expiry.Stop()
				expiry = runner.clock.NewTimer(expiresAt.Sub(now))
			}
			// A lease at its wall-clock deadline cannot be extended; the expiry
			// timer ends the turn there.
			if expiresAt.Before(wallClockDeadline) {
				renew = runner.clock.NewTimer(runner.renewDelay(now, expiresAt))
			}
		}
	}
}

// renewDelay schedules a renewal when a third of the remaining lease is left,
// brought earlier by up to a sixth of it so hosts do not renew in lockstep.
func (runner *Runner) renewDelay(now, expiresAt time.Time) time.Duration {
	remaining := expiresAt.Sub(now)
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
