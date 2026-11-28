package effectledger_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/effectledger"
)

// The reference ledger must bind a dispatch deadline as an instant, as the
// native ledger does, not by its Location or monotonic clock reading.
func TestReferenceLedgerComparesDeadlinesAsInstants(t *testing.T) {
	kst := time.FixedZone("KST", 9*3600)
	monotonic := time.Now().Add(time.Hour)
	for name, deadlines := range map[string][2]time.Time{
		"location":        {time.Unix(1_900_100_000, 0).UTC(), time.Unix(1_900_100_000, 0).In(kst)},
		"monotonic clock": {monotonic, monotonic.Round(0).In(kst)},
	} {
		t.Run(name, func(t *testing.T) {
			store := effectledger.NewReferenceStore()
			command := referenceCommand(t, 3)
			ledger := referenceLedger(t, store, command.Dispatch.Service, command.Dispatch.ProviderRouteDigest)
			prepared := cloneCommand(command)
			prepared.Dispatch.Deadline = deadlines[0]
			replayed := cloneCommand(command)
			replayed.Dispatch.Deadline = deadlines[1]

			if err := ledger.Prepare(context.Background(), prepared); err != nil {
				t.Fatalf("Prepare() error = %v", err)
			}
			if err := ledger.Prepare(context.Background(), replayed); err != nil {
				t.Fatalf("Prepare(same deadline instant) error = %v", err)
			}
			later := cloneCommand(command)
			later.Dispatch.Deadline = deadlines[1].Add(time.Nanosecond)
			if err := ledger.Prepare(context.Background(), later); !errors.Is(err, effectledger.ErrPrepareConflict) {
				t.Fatalf("Prepare(different deadline) error = %v, want ErrPrepareConflict", err)
			}

			claimed, err := ledger.ClaimStart(context.Background(), mintClaim(t, replayed))
			if err != nil {
				t.Fatalf("ClaimStart(same deadline instant) error = %v", err)
			}
			opened, ok := claimed.Open()
			if !ok || !opened.Dispatch.Deadline.Equal(deadlines[0]) {
				t.Fatalf("ClaimedCommand.Open() deadline = %v, %t; want %v", opened.Dispatch.Deadline, ok, deadlines[0])
			}
		})
	}
}

func TestReferenceLedgerClaimStartRejectsDifferentDeadline(t *testing.T) {
	store := effectledger.NewReferenceStore()
	command := referenceCommand(t, 4)
	ledger := referenceLedger(t, store, command.Dispatch.Service, command.Dispatch.ProviderRouteDigest)
	if err := ledger.Prepare(context.Background(), command); err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	later := cloneCommand(command)
	later.Dispatch.Deadline = later.Dispatch.Deadline.Add(time.Nanosecond)
	if _, err := ledger.ClaimStart(context.Background(), mintClaim(t, later)); !errors.Is(err, effectledger.ErrBindingMismatch) {
		t.Fatalf("ClaimStart(different deadline) error = %v, want ErrBindingMismatch", err)
	}
}
