package stateappbroker

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/identity"
)

func TestDurableFieldMustBeBooleanToReportADurabilityBarrier(t *testing.T) {
	for name, value := range map[string]canonical.Value{"missing": nil, "text": "false", "number": int64(0)} {
		var d decoder
		if d.durable(value) || !errors.Is(d.err, ErrInvalidResponse) || errors.Is(d.err, broker.ErrDurabilityBarrier) {
			t.Fatalf("%s durable field: %v, want ErrInvalidResponse", name, d.err)
		}
	}
	var notDurable decoder
	if notDurable.durable(false) || notDurable.err != broker.ErrDurabilityBarrier {
		t.Fatalf("durable=false: %v, want ErrDurabilityBarrier", notDurable.err)
	}
	var durable decoder
	if !durable.durable(true) || durable.err != nil {
		t.Fatalf("durable=true: %v", durable.err)
	}

	// A response that is malformed or belongs to another scope is never
	// reported as a retryable durability barrier, in either field order.
	var mismatchFirst decoder
	mismatchFirst.fail()
	mismatchFirst.durable(false)
	var mismatchLast decoder
	mismatchLast.durable(false)
	mismatchLast.fail()
	var malformedLast decoder
	malformedLast.durable(false)
	malformedLast.uint("9")
	for name, d := range map[string]*decoder{"mismatch first": &mismatchFirst, "mismatch last": &mismatchLast, "malformed last": &malformedLast} {
		if !errors.Is(d.err, broker.ErrFenceMismatch) || errors.Is(d.err, broker.ErrDurabilityBarrier) {
			t.Fatalf("%s: %v, want a fence or response error", name, d.err)
		}
	}
	if errors.Is(mismatchLast.err, ErrInvalidResponse) || !errors.Is(malformedLast.err, ErrInvalidResponse) {
		t.Fatalf("mismatch = %v, malformed = %v", mismatchLast.err, malformedLast.err)
	}
}

func TestRenewalSeparatesMalformedReceiptsFromFenceMismatchAndBarrier(t *testing.T) {
	fence := broker.Generations{TurnLease: 3, Placement: 4, Sandbox: 5, Authorization: 7}
	now := time.UnixMilli(1_900_000_000_000)
	for mode, want := range map[string]struct {
		malformed, mismatch, barrier bool
	}{
		"durable missing":  {malformed: true, mismatch: true},
		"durable text":     {malformed: true, mismatch: true},
		"sequence text":    {malformed: true, mismatch: true},
		"unknown field":    {malformed: true, mismatch: true},
		"other fence":      {mismatch: true},
		"not durable":      {barrier: true},
		"other, undurable": {mismatch: true},
	} {
		t.Run(mode, func(t *testing.T) {
			store, client, _ := makeStore(t)
			turn := sid(identity.Turn)
			response := turnScope(store, turn)
			response["fence"], response["leaseExpiresAt"], response["wallClockDeadline"] = fenceValue(fence), uint64(now.UnixMilli()+300_000), uint64(now.UnixMilli()+7_200_000)
			response["eventSequence"], response["durable"] = uint64(9), true
			other := fenceValue(broker.Generations{TurnLease: 4, Placement: 4, Sandbox: 5, Authorization: 7})
			switch mode {
			case "durable missing":
				delete(response, "durable")
			case "durable text":
				response["durable"] = "true"
			case "sequence text":
				response["eventSequence"] = "9"
			case "unknown field":
				response["extra"] = true
			case "other fence":
				response["fence"] = other
			case "not durable":
				response["durable"] = false
			case "other, undurable":
				response["fence"], response["durable"] = other, false
			}
			client.response = response
			_, err := store.RenewTurnLease(context.Background(), RenewTurnLeaseCommand{TurnID: turn, Generations: fence, OperationKey: "renew-1", Now: now})
			if errors.Is(err, ErrInvalidResponse) != want.malformed || errors.Is(err, broker.ErrFenceMismatch) != want.mismatch ||
				errors.Is(err, broker.ErrDurabilityBarrier) != want.barrier {
				t.Fatalf("RenewTurnLease() error = %v, want malformed=%v mismatch=%v barrier=%v", err, want.malformed, want.mismatch, want.barrier)
			}
		})
	}
}
