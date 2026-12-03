package broker

import (
	"context"
	"fmt"
	"reflect"
	"time"

	"github.com/hancomac/circulusd/internal/dependency"
)

const maximumDispatchStartTimeout = 5 * time.Minute

// dispatchStartFactAllowance covers the bounded subordinate-ledger fact writes
// a starter performs after its provider call ends (the model gateway allows
// 5s per write) plus modest clock skew between the coordinator's request time
// and the Session store's trusted transaction time.
const dispatchStartFactAllowance = time.Minute

// DispatchStartGrace is how long after a dispatch permit deadline a claimed
// attempt may still reach its provider or record ledger facts. A fresh start
// claim requires now < permit deadline, and StartExactAttempt then runs the
// starter on a detached timeout of at most maximumDispatchStartTimeout, so a
// claim made just before the deadline may call its provider shortly after it.
// Once deadline+grace has passed, an absent or unknown ledger record can no
// longer turn into a provider start, and recovery may close that attempt as
// unknown without ever starting the same attempt again. The Session store
// enforces the same bound with its own clock; workers/state-app
// SESSION_DISPATCH_START_GRACE_MS must stay equal to this value.
const DispatchStartGrace = maximumDispatchStartTimeout + dispatchStartFactAllowance

// dispatchStartGraceElapsed reports whether a claimed attempt is past its
// start grace at now. It is false for an unclaimed attempt.
func dispatchStartGraceElapsed(dispatch *DispatchMetadata, now time.Time) bool {
	return dispatch != nil && dispatch.Start != nil && !now.Before(dispatch.Deadline.Add(DispatchStartGrace))
}

// startClosableAt is the earliest instant at which recovery may close an
// attempt claimed under a permit with this deadline.
func startClosableAt(deadline time.Time) time.Time { return deadline.Add(DispatchStartGrace) }

// DispatchConsumer owns the complete durable-claim-to-provider-start boundary.
// Its registry is immutable after construction and every starter must honor
// the finite context supplied to Start.
type DispatchConsumer struct {
	claimer  DispatchStartClaimer
	starters map[EffectService]dispatchStarterBinding
	timeout  time.Duration
}

// DispatchStartClaimer binds the narrow durable-claim operation to the live
// production identity that serves it. Production callers must verify that
// exact adapter before it can enter the consumer graph.
type DispatchStartClaimer interface {
	dependency.ProductionProbe
	ClaimDispatchStart(context.Context, DispatchStartRequest) (DispatchStartClaim, error)
}

type dispatchStarterBinding struct {
	starter     DispatchStarter
	routeDigest Digest
}

func NewDispatchConsumer(
	verified dependency.Verified[DispatchStartClaimer],
	starters map[EffectService]DispatchStarter,
	timeout time.Duration,
) (*DispatchConsumer, error) {
	claimer, _, err := verified.Open()
	if err != nil {
		return nil, ErrDurabilityBarrier
	}
	if _, err := dependency.RequireAtomicDomain(
		[]dependency.AtomicGroup{dependency.AtomicCommandReceipt, dependency.AtomicEffectLifecycle},
		verified,
	); err != nil {
		return nil, ErrDurabilityBarrier
	}
	claimerIsNil := claimer == nil
	if !claimerIsNil {
		value := reflect.ValueOf(claimer)
		switch value.Kind() {
		case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
			claimerIsNil = value.IsNil()
		}
	}
	if claimerIsNil || timeout <= 0 || timeout > maximumDispatchStartTimeout || len(starters) == 0 {
		return nil, ErrDispatchStarterUnavailable
	}
	registry := make(map[EffectService]dispatchStarterBinding, len(starters))
	for service, starter := range starters {
		starterIsNil := starter == nil
		if !starterIsNil {
			value := reflect.ValueOf(starter)
			switch value.Kind() {
			case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
				starterIsNil = value.IsNil()
			}
		}
		if !validService(service) || starterIsNil {
			return nil, ErrDispatchStarterUnavailable
		}
		routeDigest := starter.RouteDigest()
		if routeDigest == (Digest{}) {
			return nil, ErrDispatchStarterUnavailable
		}
		registry[service] = dispatchStarterBinding{starter: starter, routeDigest: routeDigest}
	}
	return &DispatchConsumer{claimer: claimer, starters: registry, timeout: timeout}, nil
}

// StartExactAttempt makes no provider retry. Once the durable store returns a
// fresh claim, caller cancellation is detached and replaced with the finite
// consumer timeout so authority expiry cannot interrupt already-admitted
// external progress. Any starter error leaves the exact attempt unknown.
func (consumer *DispatchConsumer) StartExactAttempt(
	ctx context.Context,
	request DispatchStartRequest,
) (DispatchStartExecution, error) {
	if consumer == nil || ctx == nil {
		return DispatchStartExecution{}, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return DispatchStartExecution{}, err
	}
	binding, found := consumer.starters[request.Dispatch.Service]
	if !found {
		return DispatchStartExecution{}, ErrDispatchStarterUnavailable
	}
	if request.Dispatch.ProviderRouteDigest != binding.routeDigest {
		return DispatchStartExecution{}, ErrFenceMismatch
	}
	claim, err := consumer.claimer.ClaimDispatchStart(ctx, request)
	if err != nil {
		return DispatchStartExecution{}, err
	}
	if claim.Permit.Opaque == "" || !claim.Permit.Durable || claim.Permit.EventSequence == 0 ||
		claim.Permit.CommandDigest != request.CommandDigest ||
		!sameDispatchPermit(claim.Permit.Dispatch, request.Dispatch) {
		return DispatchStartExecution{}, fmt.Errorf("%w: consumer received a mismatched dispatch start claim", ErrFenceMismatch)
	}
	execution := DispatchStartExecution{Claim: claim, Outcome: DispatchStartOutcomeUnknown}
	if !claim.Fresh {
		return execution, ErrDispatchAlreadyStarted
	}
	startContext, cancelStart := context.WithTimeout(context.WithoutCancel(ctx), consumer.timeout)
	defer cancelStart()
	claimedStart := ClaimedDispatchStart{permit: claim.Permit, seal: dispatchStartClaimSeal}
	if err := binding.starter.Start(startContext, claimedStart); err != nil {
		return execution, fmt.Errorf("%w: starter returned without a proven outcome", ErrDispatchStartUnknown)
	}
	execution.Outcome = DispatchStartOutcomeStarted
	return execution, nil
}
