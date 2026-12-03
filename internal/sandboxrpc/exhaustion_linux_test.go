//go:build linux

package sandboxrpc

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/sandboxd"
)

// The three bounds sandboxd reports as resource_exhausted call for different
// remedies, so each carries its own reason, and a plain transport limit
// carries none.
func TestExhaustedErrorsNameTheirBound(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		err  error
		want string
	}{
		{"output backpressure", redactedError(sandboxd.ErrOutputBackpressure), ExhaustedOutputBackpressure},
		{"attachment capacity", redactedError(sandboxd.ErrAttachmentLimit), ExhaustedAttachmentCapacity},
		{"ledger", redactedError(exhaustedError(ExhaustedIdempotencyLedger, "idempotency ledger is full")), ExhaustedIdempotencyLedger},
		{"redacted twice", redactedError(redactedError(sandboxd.ErrAttachmentLimit)), ExhaustedAttachmentCapacity},
		{"transport size limit", connect.NewError(connect.CodeResourceExhausted, errors.New("message too large")), ""},
		{"other code", redactedError(sandboxd.ErrStdinClosed), ""},
		{"not an RPC error", errors.New("plain"), ""},
	} {
		if connect.CodeOf(test.err) == connect.CodeResourceExhausted != (test.name != "other code" && test.name != "not an RPC error") {
			t.Fatalf("%s: code = %v", test.name, connect.CodeOf(test.err))
		}
		if got := ExhaustedReason(test.err); got != test.want {
			t.Fatalf("%s: ExhaustedReason() = %q, want %q", test.name, got, test.want)
		}
	}
}

// The reason survives the wire: a client refused for attachment capacity can
// tell it from a full idempotency ledger.
func TestAttachmentCapacityReasonReachesTheClient(t *testing.T) {
	t.Parallel()

	runner := sandboxd.NewFakeRunner()
	server, client := startTestTransportWithSupervisor(t, runner, func(config *sandboxd.Config) {
		config.MaximumAttachments = 1
	})
	defer server.Close()
	defer client.Close()
	spawned, err := client.Spawn(context.Background(), validSpawnRequest("capacity-spawn-0001", "capacity-invocati"))
	if err != nil {
		t.Fatal(err)
	}
	process := nextFakeProcess(t, runner)
	defer process.Complete(sandboxd.RunResult{ExitCode: 0})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	holder, err := client.Attach(ctx, &v1.AttachProcessRequest{Meta: idempotentMeta("capacity-attach-01"), Process: spawned.GetProcess()})
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if !holder.Receive() {
		t.Fatalf("first attachment received nothing: %v", holder.Err())
	}
	refused, err := client.Attach(ctx, &v1.AttachProcessRequest{Meta: idempotentMeta("capacity-attach-02"), Process: spawned.GetProcess()})
	if err != nil {
		t.Fatal(err)
	}
	defer refused.Close()
	if refused.Receive() {
		t.Fatal("second attachment was admitted beyond the capacity of one")
	}
	if err := refused.Err(); connect.CodeOf(err) != connect.CodeResourceExhausted || ExhaustedReason(err) != ExhaustedAttachmentCapacity {
		t.Fatalf("second attachment error = %v (reason %q), want resource_exhausted with %q", err, ExhaustedReason(err), ExhaustedAttachmentCapacity)
	}
}
