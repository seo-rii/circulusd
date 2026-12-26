package turncontrol

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/identity"
)

func TestCanceledTurnDoesNotStart(t *testing.T) {
	clock := newFakeClock()
	runner, err := NewRunner(Config{Renewer: newFakeRenewer(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	lease := Lease{TurnID: testID(t, identity.Turn, "A"), Generations: testFence, ExpiresAt: clock.Now().Add(testTTL)}
	ran := false
	err = runner.Run(ctx, lease, func(context.Context) error {
		ran = true
		return nil
	})
	if ran || !errors.Is(err, context.Canceled) {
		t.Fatalf("Run with a canceled parent: ran=%v err=%v", ran, err)
	}
}

// Simulate a wall-clock correction just after the admission clock sample,
// before the renewal goroutine has been scheduled. No monotonic time passes.
type steppingClock struct {
	*fakeClock
	step time.Duration
}

func (clock *steppingClock) Now() time.Time {
	now := clock.fakeClock.Now()
	clock.StepWall(clock.step)
	return now
}

func TestRunPlacesTheLeaseOnTheMonotonicClockAtAdmission(t *testing.T) {
	clock := &steppingClock{fakeClock: newFakeClock(), step: -time.Hour}
	runner, err := NewRunner(Config{Renewer: newFakeRenewer(), Clock: clock, Jitter: func(time.Duration) time.Duration { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	lease := Lease{TurnID: testID(t, identity.Turn, "A"), Generations: testFence, ExpiresAt: clock.fakeClock.Now().Add(testTTL)}
	err = runner.Run(t.Context(), lease, func(context.Context) error {
		if delay := clock.waitPending(t, 2); delay != testTTL-testTTL/3 {
			t.Errorf("first renewal in %s after a wall-clock step, want %s", delay, testTTL-testTTL/3)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRunRejectsUnconfirmedAndLateLeaseExtensions(t *testing.T) {
	for _, scenario := range []string{"not durable", "missing event sequence", "zero expiry", "regressed deadline", "changed deadline", "late success", "late transient error"} {
		t.Run(scenario, func(t *testing.T) {
			h := startTurn(t)
			h.ctx(t)
			if scenario == "changed deadline" {
				h.renewOnce(t)
			}
			h.clock.Advance(h.clock.waitPending(t, 2))
			call := h.renewer.next(t)
			reply := renewalResult{renewal: renewal(h.turn, h.clock.Now().Add(testTTL), h.start.Add(testWallClock))}
			want := broker.ErrFenceMismatch
			switch scenario {
			case "not durable":
				reply.renewal.Durable = false
			case "missing event sequence":
				reply.renewal.EventSequence = 0
			case "zero expiry":
				reply.renewal.LeaseExpiresAt = time.Time{}
			case "regressed deadline":
				reply.renewal.WallClockDeadline = h.start.Add(testTTL - time.Second)
				reply.renewal.LeaseExpiresAt = reply.renewal.WallClockDeadline
			case "changed deadline":
				reply.renewal.WallClockDeadline = reply.renewal.WallClockDeadline.Add(time.Hour)
			default:
				// The timer's delivery can lag the deadline. Force the reply
				// to be observed first, exactly at the old lease's expiry.
				h.clock.mu.Lock()
				h.clock.mono += h.start.Add(testTTL).Sub(h.clock.now)
				h.clock.now = h.start.Add(testTTL)
				h.clock.mu.Unlock()
				want = broker.ErrLeaseExpired
				if scenario == "late transient error" {
					reply.err = broker.ErrDurabilityBarrier
				}
			}
			call.reply <- reply
			h.clock.waitUntil(t, func(count int, _ time.Duration) bool { return count != 1 })
			if pending := h.clock.pending(); len(pending) != 0 {
				t.Fatalf("invalid renewal left the turn running with timers %v", pending)
			}
			if err := h.wait(t); !errors.Is(err, ErrLeaseLost) || !errors.Is(err, want) {
				t.Fatalf("Run returned %v, want lease loss due to %v", err, want)
			}
			h.renewer.none(t)
		})
	}
}

func TestRunDoesNotStartRenewalWhenItsTimerArrivesAtExpiry(t *testing.T) {
	h := startTurn(t)
	h.ctx(t)
	delay := h.clock.waitPending(t, 2)
	// Deliver the renewal tick at expiry before the separate expiry timer.
	h.clock.mu.Lock()
	h.clock.mono += testTTL
	h.clock.now = h.start.Add(testTTL)
	for timer := range h.clock.timers {
		if timer.at == h.clock.mono-testTTL+delay {
			delete(h.clock.timers, timer)
			timer.ch <- h.clock.now
		}
	}
	h.clock.mu.Unlock()
	if err := h.wait(t); !errors.Is(err, ErrLeaseLost) || !errors.Is(err, broker.ErrLeaseExpired) {
		t.Fatalf("Run returned %v, want lease expiry", err)
	}
	h.renewer.none(t)
}
