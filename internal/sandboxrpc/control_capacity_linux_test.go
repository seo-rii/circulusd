//go:build linux

package sandboxrpc

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/sandboxd"
	"google.golang.org/protobuf/proto"
)

func TestSandboxWireControlWhenSpawnFillsLedger(t *testing.T) {
	t.Parallel()
	runner := sandboxd.NewFakeRunner()
	server, client := startTestTransportWithRunner(t, runner, withKeyLimit(1))
	defer server.Close()
	defer client.Close()

	ctx := context.Background()
	spawn := validSpawnRequest("key-limit-spawn-01", "key-limit-invocation")
	spawned, err := client.Spawn(ctx, spawn)
	if err != nil {
		t.Fatal(err)
	}
	process := nextFakeProcess(t, runner)
	defer process.Complete(sandboxd.RunResult{})
	handle := spawned.GetProcess()
	if _, err := client.Spawn(ctx, validSpawnRequest("key-limit-spawn-02", "other-invocation")); ExhaustedReason(err) != ExhaustedIdempotencyLedger {
		t.Fatalf("another Spawn() error = %v, want a full ledger", err)
	}
	if response, err := client.CloseStdin(ctx, &v1.CloseStdinRequest{
		Meta: idempotentMeta("key-limit-close-01"), Process: handle,
	}); err != nil || !response.GetClosed() {
		t.Errorf("CloseStdin() = (%v, %v)", response, err)
	}
	if response, err := client.Signal(ctx, &v1.SignalProcessRequest{
		Meta: idempotentMeta("key-limit-signal-01"), Process: handle, Signal: v1.ProcessSignal_PROCESS_SIGNAL_INTERRUPT,
	}); err != nil || !response.GetDelivered() {
		t.Errorf("Signal() = (%v, %v)", response, err)
	}
	cancel := &v1.CancelProcessRequest{
		Meta: idempotentMeta("key-limit-cancel-01"), Process: handle, Reason: "requested",
	}
	for attempt := range 2 {
		response, err := client.Cancel(ctx, proto.Clone(cancel).(*v1.CancelProcessRequest))
		if err != nil || !response.GetProcessGroupTerminationStarted() {
			t.Errorf("Cancel(%d) = (%v, %v)", attempt, response, err)
		}
	}
	waited, err := client.Wait(ctx, &v1.WaitProcessRequest{
		Meta: idempotentMeta("key-limit-wait-01"), Process: handle,
	})
	if err != nil || !waited.GetResult().GetCancelled() {
		t.Errorf("Wait() = (%v, %v), want cancelled", waited, err)
	}
	if signals := process.Signals(); len(signals) != 2 || signals[0] != sandboxd.SignalInterrupt || signals[1] != sandboxd.SignalCancel {
		t.Errorf("delivered signals = %v, want interrupt and cancel once each", signals)
	}
	cancel.Reason = "different reason"
	if _, err := client.Cancel(ctx, cancel); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Errorf("conflicting Cancel() error = %v, want already exists", err)
	}
	if _, err := client.Spawn(ctx, spawn); err != nil || runner.StartCount() != 1 {
		t.Errorf("Spawn() retry error = %v, starts = %d, want original receipt", err, runner.StartCount())
	}
}

// Exercise the full generation limit without opening thousands of sockets.
func TestLedgerReservationsBoundLiveKeysAndReleaseCapacity(t *testing.T) {
	t.Parallel()
	clock := &wireTestClock{now: time.Now()}
	handler := &rpcHandler{
		keyLimit: sharedIdempotencyKeys, now: clock.Now,
		operations: make(map[string]*operationCall),
	}
	run := func(method string, index int) error {
		key := idempotentMeta(fmt.Sprintf("capacity-%d", index))
		_, err := handler.runOnce(t.Context(), method, key, [sha256.Size]byte{}, keepReceipt, func() (proto.Message, error) {
			return &v1.RpcResponseMeta{}, nil
		})
		return err
	}
	fill := func(method string, count int) {
		t.Helper()
		for i := range count {
			if err := run(method, i); err != nil {
				t.Fatalf("%s(%d): %v", method, i, err)
			}
		}
		if err := run(method, count); ExhaustedReason(err) != ExhaustedIdempotencyLedger {
			t.Fatalf("%s overflow error = %v, want a full ledger", method, err)
		}
	}
	fill("spawn", sharedIdempotencyKeys)
	fill("signal", reservedKeysPerClass)

	// Live waits can occupy their entire reservation alongside the retained
	// receipts. Even then, cancellation must still have room.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{}, reservedKeysPerClass)
	finished := make(chan error, reservedKeysPerClass)
	for i := range reservedKeysPerClass {
		go func() {
			key := idempotentMeta(fmt.Sprintf("capacity-wait-%d", i))
			_, err := handler.runOnce(ctx, "wait", key, [sha256.Size]byte{}, keepNoReceipt, func() (proto.Message, error) {
				started <- struct{}{}
				<-ctx.Done()
				return nil, ctx.Err()
			})
			finished <- err
		}()
	}
	for range reservedKeysPerClass {
		select {
		case <-started:
		case err := <-finished:
			t.Fatalf("wait ended before cancellation: %v", err)
		}
	}
	if err := run("wait", 0); ExhaustedReason(err) != ExhaustedIdempotencyLedger {
		t.Fatalf("wait overflow error = %v, want a full ledger", err)
	}
	fill("cancel", reservedKeysPerClass)
	if got := len(handler.operations); got != maximumIdempotencyKeys {
		t.Fatalf("live keys = %d, want %d", got, maximumIdempotencyKeys)
	}

	cancel()
	for range reservedKeysPerClass {
		if err := <-finished; connect.CodeOf(err) != connect.CodeCanceled {
			t.Fatalf("cancelled wait error = %v", err)
		}
	}
	if err := run("spawn", sharedIdempotencyKeys); ExhaustedReason(err) != ExhaustedIdempotencyLedger {
		t.Fatalf("spawn borrowed wait capacity: %v", err)
	}
	clock.Advance(idempotencyReceiptRetention)
	handler.mu.Lock()
	handler.sweepLocked(true)
	handler.mu.Unlock()
	if len(handler.operations) != 0 || handler.keyCounts != [operationClassCount]int{} {
		t.Fatalf("after cancellations and expiry: keys=%d counts=%v", len(handler.operations), handler.keyCounts)
	}
}
