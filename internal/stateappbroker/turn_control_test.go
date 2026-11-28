package stateappbroker

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/identity"
)

func turnScope(store *Store, turn identity.ID) canonical.Map {
	return canonical.Map{"tenantId": store.scope.TenantID, "workspaceId": store.scope.WorkspaceID, "userId": store.user.String(), "sessionId": store.scope.SessionID, "turnId": turn.String()}
}

func TestRenewTurnLeaseSendsTheExactFenceAndDecodesTheOriginalReceipt(t *testing.T) {
	fence := broker.Generations{TurnLease: 3, Placement: 4, Sandbox: 5, Authorization: 7}
	now := time.UnixMilli(1_900_000_000_000)
	for _, mode := range []string{"valid", "other turn", "other fence", "past wall clock", "not durable", "unknown field"} {
		t.Run(mode, func(t *testing.T) {
			store, client, _ := makeStore(t)
			turn := sid(identity.Turn)
			response := turnScope(store, turn)
			response["fence"], response["leaseExpiresAt"], response["wallClockDeadline"] = fenceValue(fence), uint64(now.UnixMilli()+300_000), uint64(now.UnixMilli()+7_200_000)
			response["eventSequence"], response["durable"] = uint64(9), true
			switch mode {
			case "other turn":
				other, _ := identity.Parse(identity.Turn, "turn_"+"B"+"AAAAAAAAAAAAAAAAAAAAAAAAA")
				response["turnId"] = other.String()
			case "other fence":
				response["fence"] = fenceValue(broker.Generations{TurnLease: 4, Placement: 4, Sandbox: 5, Authorization: 7})
			case "past wall clock":
				response["wallClockDeadline"] = uint64(now.UnixMilli() + 1)
			case "not durable":
				response["durable"] = false
			case "unknown field":
				response["extra"] = true
			}
			client.response = response
			renewal, err := store.RenewTurnLease(context.Background(), RenewTurnLeaseCommand{TurnID: turn, Generations: fence, OperationKey: "renew-1", Now: now})
			if client.request.Operation != "renew-lease" || !reflect.DeepEqual(client.request.Body, canonical.Map{"turnId": turn.String(), "fence": fenceValue(fence), "operationKey": "renew-1", "nowUnixMs": now.UnixMilli()}) {
				t.Fatalf("wire body = %#v", client.request)
			}
			if mode != "valid" {
				if err == nil {
					t.Fatal("invalid renewal receipt accepted")
				}
				return
			}
			want := TurnLeaseRenewal{TenantID: sid(identity.Tenant), WorkspaceID: sid(identity.Workspace), UserID: sid(identity.Subject), SessionID: sid(identity.Session), TurnID: turn,
				Generations: fence, LeaseExpiresAt: now.Add(5 * time.Minute), WallClockDeadline: now.Add(2 * time.Hour), EventSequence: 9, Durable: true}
			if err != nil || renewal != want {
				t.Fatalf("renewal = %+v, %v", renewal, err)
			}
		})
	}
}

func TestTurnControlRejectsInvalidCommandsBeforeTransport(t *testing.T) {
	store, client, _ := makeStore(t)
	turn := sid(identity.Turn)
	now := time.UnixMilli(1_900_000_000_000)
	fence := broker.Generations{TurnLease: 3, Authorization: 7}
	for name, call := range map[string]func() error{
		"stale authorization": func() error {
			_, err := store.RenewTurnLease(context.Background(), RenewTurnLeaseCommand{TurnID: turn, Generations: broker.Generations{TurnLease: 3, Authorization: 6}, OperationKey: "k", Now: now})
			return err
		},
		"not a turn": func() error {
			_, err := store.RenewTurnLease(context.Background(), RenewTurnLeaseCommand{TurnID: sid(identity.Session), Generations: fence, OperationKey: "k", Now: now})
			return err
		},
		"empty key": func() error {
			_, err := store.RenewTurnLease(context.Background(), RenewTurnLeaseCommand{TurnID: turn, Generations: fence, Now: now})
			return err
		},
		"sub-millisecond time": func() error {
			_, err := store.RenewTurnLease(context.Background(), RenewTurnLeaseCommand{TurnID: turn, Generations: fence, OperationKey: "k", Now: now.Add(1)})
			return err
		},
		"empty reason": func() error {
			_, err := store.RequestTurnAbort(context.Background(), RequestTurnAbortCommand{TurnID: turn, OperationKey: "k"})
			return err
		},
		"control reason": func() error {
			_, err := store.RequestTurnAbort(context.Background(), RequestTurnAbortCommand{TurnID: turn, OperationKey: "k", Reason: "a\nb"})
			return err
		},
		"finalize without key": func() error {
			_, err := store.FinalizeTurnAbort(context.Background(), FinalizeTurnAbortCommand{TurnID: turn})
			return err
		},
	} {
		if err := call(); !errors.Is(err, broker.ErrInvalidRequest) {
			t.Fatalf("%s: got %v", name, err)
		}
	}
	if client.calls != 0 {
		t.Fatal("invalid turn control reached the state owner")
	}
}

func TestAbortEntrypointsSendTurnBoundBodiesAndDecodeTheirStatus(t *testing.T) {
	store, client, _ := makeStore(t)
	turn := sid(identity.Turn)
	receipt := func(status string) canonical.Map {
		response := turnScope(store, turn)
		response["status"], response["eventSequence"], response["durable"] = status, uint64(4), true
		return response
	}
	for _, status := range []TurnAbortStatus{TurnAbortActive, TurnAbortNeedsConfirmation, TurnAbortAborted, TurnAbortQueued} {
		client.response = receipt(string(status))
		got, err := store.RequestTurnAbort(context.Background(), RequestTurnAbortCommand{TurnID: turn, OperationKey: "abort-1", Reason: "user-cancel"})
		if err != nil || got.Status != status || got.TurnID != turn || got.EventSequence != 4 || !got.Durable {
			t.Fatalf("%s: %+v %v", status, got, err)
		}
		if client.request.Operation != "request-abort" || !reflect.DeepEqual(client.request.Body, canonical.Map{"turnId": turn.String(), "operationKey": "abort-1", "abortReason": "user-cancel"}) {
			t.Fatalf("wire body = %#v", client.request)
		}
	}
	client.response = receipt("cancelled")
	if _, err := store.RequestTurnAbort(context.Background(), RequestTurnAbortCommand{TurnID: turn, OperationKey: "abort-1", Reason: "user-cancel"}); err == nil {
		t.Fatal("unknown abort status accepted")
	}
	client.response = receipt("aborted")
	got, err := store.FinalizeTurnAbort(context.Background(), FinalizeTurnAbortCommand{TurnID: turn, OperationKey: "finalize-1"})
	if err != nil || got.Status != TurnAbortAborted {
		t.Fatalf("finalize: %+v %v", got, err)
	}
	if client.request.Operation != "finalize-abort" || !reflect.DeepEqual(client.request.Body, canonical.Map{"turnId": turn.String(), "operationKey": "finalize-1"}) {
		t.Fatalf("wire body = %#v", client.request)
	}
	for _, status := range []string{"active", "queued"} {
		client.response = receipt(status)
		if _, err := store.FinalizeTurnAbort(context.Background(), FinalizeTurnAbortCommand{TurnID: turn, OperationKey: "finalize-1"}); err == nil {
			t.Fatalf("finalize accepted status %s", status)
		}
	}
	other := receipt("aborted")
	other["tenantId"] = sid(identity.Subject).String()
	client.response = other
	if _, err := store.FinalizeTurnAbort(context.Background(), FinalizeTurnAbortCommand{TurnID: turn, OperationKey: "finalize-1"}); err == nil {
		t.Fatal("receipt from another scope accepted")
	}
	for _, value := range []canonical.Value{nil, true, canonical.Array{}, canonical.Map{}} {
		client.response = value
		_, _ = store.RenewTurnLease(context.Background(), RenewTurnLeaseCommand{TurnID: turn, Generations: broker.Generations{Authorization: 7}, OperationKey: "k", Now: time.UnixMilli(1)})
		_, _ = store.RequestTurnAbort(context.Background(), RequestTurnAbortCommand{TurnID: turn, OperationKey: "k", Reason: "r"})
		_, _ = store.FinalizeTurnAbort(context.Background(), FinalizeTurnAbortCommand{TurnID: turn, OperationKey: "k"})
	}
}
