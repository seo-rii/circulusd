//go:build linux

package sandboxrpc

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/sandboxd"
	"google.golang.org/protobuf/proto"
)

// testKeyLimit stands in for sharedIdempotencyKeys so that the volume tests
// cross the bound quickly under the race detector.
const testKeyLimit = 64

func withKeyLimit(limit int) func(*Server) {
	return func(server *Server) { server.handler.keyLimit = limit }
}

func TestSandboxWireLedgerOutlivesThousandsOfKeyedCalls(t *testing.T) {
	t.Parallel()

	runner := sandboxd.NewFakeRunner()
	server, client := startTestTransportWithRunner(t, runner, withKeyLimit(testKeyLimit))
	defer server.Close()
	defer client.Close()
	spawnRequest := validSpawnRequest("ledger-volume-spawn", "ledger-volume-invo")
	spawnRequest.TimeoutMs = uint64(10 * time.Minute / time.Millisecond)
	spawned, err := client.Spawn(context.Background(), spawnRequest)
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	process := nextFakeProcess(t, runner)
	const calls = 16 * testKeyLimit
	// A long-lived stdio server is fed chunk by chunk under fresh keys.
	for sequence := uint64(1); sequence <= calls; sequence++ {
		if _, err := client.WriteStdin(context.Background(), &v1.WriteStdinRequest{
			Meta:          idempotentMeta(fmt.Sprintf("ledger-volume-stdin-%d", sequence)),
			Process:       spawned.GetProcess(),
			ChunkSequence: sequence,
			Data:          []byte{'x'},
		}); err != nil {
			t.Fatalf("WriteStdin(chunk %d) error = %v", sequence, err)
		}
	}
	if got := len(process.StdinBytes()); got != calls {
		t.Fatalf("stdin received %d bytes, want %d", got, calls)
	}
	process.Complete(sandboxd.RunResult{ExitCode: 0})
	// A caller polls the same process's result under fresh keys.
	for index := range calls {
		waited, err := client.Wait(context.Background(), &v1.WaitProcessRequest{
			Meta:    idempotentMeta(fmt.Sprintf("ledger-volume-wait-%d", index)),
			Process: spawned.GetProcess(),
		})
		if err != nil {
			t.Fatalf("Wait(%d) error = %v", index, err)
		}
		if waited.GetResult().GetExitCode() != 0 {
			t.Fatalf("Wait(%d) = %v", index, waited)
		}
	}
	if _, err := client.Spawn(context.Background(), validSpawnRequest("ledger-volume-next", "ledger-volume-next")); err != nil {
		t.Fatalf("Spawn() after %d keyed calls error = %v", 2*calls, err)
	}
	nextFakeProcess(t, runner).Complete(sandboxd.RunResult{ExitCode: 0})
}

type wireTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *wireTestClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *wireTestClock) Advance(delta time.Duration) {
	clock.mu.Lock()
	clock.now = clock.now.Add(delta)
	clock.mu.Unlock()
}

// sweptLedger runs the receipt sweep at the current clock reading and
// reports which keys and process bindings remain.
func sweptLedger(server *Server) (keys map[string]bool, bindings int) {
	server.handler.mu.Lock()
	defer server.handler.mu.Unlock()
	server.handler.sweepLocked(true)
	keys = make(map[string]bool, len(server.handler.operations))
	for key := range server.handler.operations {
		keys[key] = true
	}
	return keys, len(server.handler.processes)
}

func TestSandboxWireReceiptsExpireAfterRetention(t *testing.T) {
	t.Parallel()

	clock := &wireTestClock{now: time.Now()}
	runner := sandboxd.NewFakeRunner()
	server, client := startTestTransportWithSupervisor(t, runner, func(config *sandboxd.Config) {
		config.Clock = clock.Now
	})
	defer server.Close()
	defer client.Close()

	// validSpawnRequest's workspace permit expires 30 minutes from now, before
	// its dispatch deadline.
	spawnRequest := validSpawnRequest("retention-spawn-01", "retention-invocation")
	spawnKey := "spawn\x00" + string(spawnRequest.GetMeta().GetIdempotencyKey())
	spawned, err := client.Spawn(context.Background(), spawnRequest)
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	process := nextFakeProcess(t, runner)
	defer process.Complete(sandboxd.RunResult{ExitCode: 0})

	signal := &v1.SignalProcessRequest{
		Meta:    idempotentMeta("retention-signal-1"),
		Process: spawned.GetProcess(),
		Signal:  v1.ProcessSignal_PROCESS_SIGNAL_INTERRUPT,
	}
	signalKey := "signal\x00" + string(signal.GetMeta().GetIdempotencyKey())
	for attempt := range 2 {
		delivered, err := client.Signal(context.Background(), proto.Clone(signal).(*v1.SignalProcessRequest))
		if err != nil || !delivered.GetDelivered() {
			t.Fatalf("Signal(attempt %d) = (%v, %v)", attempt, delivered, err)
		}
	}
	if signals := process.Signals(); len(signals) != 1 {
		t.Fatalf("same-key Signal() retry inside retention delivered %v, want one signal", signals)
	}
	write := &v1.WriteStdinRequest{
		Meta: idempotentMeta("retention-stdin-01"), Process: spawned.GetProcess(),
		ChunkSequence: 1, Data: []byte("chunk"),
	}
	if _, err := client.WriteStdin(context.Background(), write); err != nil {
		t.Fatalf("WriteStdin() error = %v", err)
	}
	keys, bindings := sweptLedger(server)
	if !keys[spawnKey] || !keys[signalKey] || len(keys) != 2 || bindings != 1 {
		t.Fatalf("ledger keys = %d (spawn %v, signal %v), bindings = %d; want only the spawn and signal receipts",
			len(keys), keys[spawnKey], keys[signalKey], bindings)
	}
	// The chunk sequence, not a receipt, answers a repeated chunk.
	repeated, err := client.WriteStdin(context.Background(), write)
	if err != nil || repeated.GetAcceptedSequence() != 1 || string(process.StdinBytes()) != "chunk" {
		t.Fatalf("WriteStdin(retry) = (%v, %v), stdin %q; want the accepted chunk once", repeated, err, process.StdinBytes())
	}

	clock.Advance(idempotencyReceiptRetention - time.Millisecond)
	if keys, _ := sweptLedger(server); !keys[signalKey] {
		t.Fatal("signal receipt expired before its retention")
	}
	clock.Advance(time.Millisecond)
	if keys, _ := sweptLedger(server); keys[signalKey] || !keys[spawnKey] {
		t.Fatalf("after receipt retention: signal kept %v, spawn kept %v; want only the spawn receipt", keys[signalKey], keys[spawnKey])
	}
	// The Spawn receipt outlives its retention while the permits are valid.
	again, err := client.Spawn(context.Background(), proto.Clone(spawnRequest).(*v1.SpawnProcessRequest))
	if err != nil || !proto.Equal(again.GetProcess(), spawned.GetProcess()) || runner.StartCount() != 1 {
		t.Fatalf("Spawn(retry) = (%v, %v) with %d starts, want the original handle", again, err, runner.StartCount())
	}

	process.Complete(sandboxd.RunResult{ExitCode: 4})
	waited, err := client.Wait(context.Background(), &v1.WaitProcessRequest{
		Meta: idempotentMeta("retention-wait-001"), Process: spawned.GetProcess(),
	})
	if err != nil || waited.GetResult().GetExitCode() != 4 {
		t.Fatalf("Wait() = (%v, %v)", waited, err)
	}
	// Once the supervisor evicts the finished process, its binding goes too
	// and the handle answers NotFound.
	clock.Advance(sandboxd.DefaultTerminalRetention)
	if _, bindings := sweptLedger(server); bindings != 0 {
		t.Fatalf("process bindings after eviction = %d, want 0", bindings)
	}
	if _, err := client.Wait(context.Background(), &v1.WaitProcessRequest{
		Meta: idempotentMeta("retention-wait-002"), Process: spawned.GetProcess(),
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("Wait() after eviction error = %v, want not found", err)
	}
	// Still inside the permits, a Spawn retry is answered from the receipt and
	// does not start the evicted process again.
	if _, err := client.Spawn(context.Background(), proto.Clone(spawnRequest).(*v1.SpawnProcessRequest)); err != nil || runner.StartCount() != 1 {
		t.Fatalf("Spawn(retry after eviction) error = %v with %d starts, want the receipt", err, runner.StartCount())
	}

	// Past the workspace permit's expiry the receipt is gone, and the retry
	// is refused by permit validation instead of starting a second process.
	clock.Advance(31*time.Minute - idempotencyReceiptRetention - sandboxd.DefaultTerminalRetention)
	if keys, _ := sweptLedger(server); keys[spawnKey] {
		t.Fatal("spawn receipt outlived its permits")
	}
	if _, err := client.Spawn(context.Background(), proto.Clone(spawnRequest).(*v1.SpawnProcessRequest)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("Spawn(retry after permit expiry) error = %v, want failed precondition", err)
	}
	if runner.StartCount() != 1 {
		t.Fatalf("runner starts = %d, want 1", runner.StartCount())
	}
}

// A Spawn receipt must expire on the clock that judges its permits. The
// permits are checked against wall-clock milliseconds, so a receipt kept by
// monotonic time could expire while a wall clock stepped backwards still
// admits the same key (review 2026-12-02, X-9).
func TestSandboxWireSpawnReceiptExpiresOnThePermitClock(t *testing.T) {
	t.Parallel()

	runner := sandboxd.NewFakeRunner()
	server, client := startTestTransportWithRunner(t, runner)
	defer server.Close()
	defer client.Close()
	// The workspace permit expires before the receipt retention ends, so the
	// retention, not the permit expiry, sets the receipt's lifetime.
	spawnRequest := validSpawnRequest("permit-clock-spawn", "permit-clock-invo")
	permitExpiry := time.Now().Add(idempotencyReceiptRetention / 2)
	spawnRequest.WorkspaceProtection.ExpiresAtUnixMs = uint64(permitExpiry.UnixMilli())
	before := time.Now()
	if _, err := client.Spawn(context.Background(), spawnRequest); err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	nextFakeProcess(t, runner).Complete(sandboxd.RunResult{ExitCode: 0})
	server.handler.mu.Lock()
	call := server.handler.operations["spawn\x00"+string(spawnRequest.GetMeta().GetIdempotencyKey())]
	var expiresAt time.Time
	if call != nil {
		expiresAt = call.expiresAt
	}
	server.handler.mu.Unlock()
	if call == nil {
		t.Fatal("spawn receipt was not kept")
	}
	if expiresAt.Before(before.Add(idempotencyReceiptRetention)) {
		t.Fatalf("spawn receipt expires at %s, want at least the receipt retention", expiresAt)
	}
	if expiresAt != expiresAt.Round(0) {
		t.Fatalf("spawn receipt expiry %s carries a monotonic reading; want the wall clock that judges its permits", expiresAt)
	}
}

func TestSandboxWireKeyLimitCountsOnlyLiveReceipts(t *testing.T) {
	t.Parallel()

	clock := &wireTestClock{now: time.Now()}
	runner := sandboxd.NewFakeRunner()
	server, client := startTestTransportWithSupervisor(t, runner, func(config *sandboxd.Config) {
		config.Clock = clock.Now
	}, withKeyLimit(testKeyLimit))
	defer server.Close()
	defer client.Close()
	spawned, err := client.Spawn(context.Background(), validSpawnRequest("key-limit-spawn-01", "key-limit-invocation"))
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	process := nextFakeProcess(t, runner)
	defer process.Complete(sandboxd.RunResult{ExitCode: 0})
	signal := func(index int) error {
		_, err := client.Signal(context.Background(), &v1.SignalProcessRequest{
			Meta:    idempotentMeta(fmt.Sprintf("key-limit-signal-%d", index)),
			Process: spawned.GetProcess(),
			Signal:  v1.ProcessSignal_PROCESS_SIGNAL_INTERRUPT,
		})
		return err
	}
	// The Spawn receipt and signal receipts fill the shared budget and
	// the signal reservation. Cancel and Wait still have independent room.
	const limit = testKeyLimit + reservedKeysPerClass
	for index := 1; index < limit; index++ {
		if err := signal(index); err != nil {
			t.Fatalf("Signal(%d) error = %v", index, err)
		}
	}
	err = signal(limit)
	if connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("Signal() beyond the live receipts error = %v, want resource exhausted", err)
	}
	if reason := ExhaustedReason(err); reason != ExhaustedIdempotencyLedger {
		t.Fatalf("Signal() beyond the live receipts reason = %q, want %q", reason, ExhaustedIdempotencyLedger)
	}
	clock.Advance(idempotencyReceiptRetention)
	if err := signal(limit); err != nil {
		t.Fatalf("Signal() after the receipts expired error = %v", err)
	}
}
