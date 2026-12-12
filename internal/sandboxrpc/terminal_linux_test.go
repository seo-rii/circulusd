//go:build linux

package sandboxrpc

import (
	"context"
	"strings"
	"testing"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/sandboxd"
	"google.golang.org/protobuf/proto"
)

func TestAttachAndWaitReportRunnerFailureAfterZeroExit(t *testing.T) {
	t.Parallel()
	server, client, runner := startTestTransport(t)
	defer server.Close()
	defer client.Close()
	ctx := context.Background()
	spawned, err := client.Spawn(ctx, validSpawnRequest("failure-spawn-01", "failure-invoke01"))
	if err != nil {
		t.Fatal(err)
	}
	process := nextFakeProcess(t, runner)
	const diagnostic = "private cleanup diagnostic"
	process.Complete(sandboxd.RunResult{ExitCode: 0, Error: diagnostic})
	waited, err := client.Wait(ctx, &v1.WaitProcessRequest{
		Meta: idempotentMeta("failure-wait"), Process: spawned.GetProcess(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if waited.GetState() != v1.ProcessLifecycleState_PROCESS_LIFECYCLE_STATE_FAILED {
		t.Fatalf("Wait state = %v, want failed", waited.GetState())
	}
	// Reconnect after the start event. The exit alone must carry the failure.
	stream, err := client.Attach(ctx, &v1.AttachProcessRequest{
		Meta: idempotentMeta("failure-attach"), Process: spawned.GetProcess(), AfterSequence: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if !stream.Receive() {
		t.Fatalf("missing exit event: %v", stream.Err())
	}
	exit := stream.Msg().GetExit()
	if exit.GetState() != waited.GetState() || exit.GetExitCode() != 0 ||
		exit.GetFailure() != v1.ProcessResult_FAILURE_RUNNER || !proto.Equal(exit, waited.GetResult()) {
		t.Fatalf("Attach exit = %v, Wait = %v", exit, waited)
	}
	if strings.Contains(exit.String(), diagnostic) || strings.Contains(waited.String(), diagnostic) {
		t.Fatal("runner diagnostic escaped into the wire result")
	}
	if stream.Receive() || stream.Err() != nil {
		t.Fatalf("unexpected event or error after exit: %v", stream.Err())
	}
}

func TestProcessResultFailureCategories(t *testing.T) {
	for reason, failure := range map[sandboxd.ExitReason]v1.ProcessResult_Failure{
		sandboxd.ExitReasonExited:      v1.ProcessResult_FAILURE_UNSPECIFIED,
		sandboxd.ExitReasonCanceled:    v1.ProcessResult_FAILURE_UNSPECIFIED,
		sandboxd.ExitReasonDeadline:    v1.ProcessResult_FAILURE_UNSPECIFIED,
		sandboxd.ExitReasonSignaled:    v1.ProcessResult_FAILURE_UNSPECIFIED,
		sandboxd.ExitReasonFailed:      v1.ProcessResult_FAILURE_RUNNER,
		sandboxd.ExitReasonFenced:      v1.ProcessResult_FAILURE_FENCED,
		sandboxd.ExitReasonOutputLimit: v1.ProcessResult_FAILURE_OUTPUT_LIMIT,
	} {
		t.Run(string(reason), func(t *testing.T) {
			want := v1.ProcessLifecycleState_PROCESS_LIFECYCLE_STATE_EXITED
			if failure != v1.ProcessResult_FAILURE_UNSPECIFIED {
				want = v1.ProcessLifecycleState_PROCESS_LIFECYCLE_STATE_FAILED
			}
			got, err := wireProcessResult(sandboxd.ProcessResult{Reason: reason, ExitCode: 23, FinishedAt: time.Now()})
			if err != nil || !validProcessResult(got) || got.GetState() != want || got.GetFailure() != failure || got.GetExitCode() != 23 ||
				got.GetOutputTruncated() != (reason == sandboxd.ExitReasonOutputLimit) ||
				got.GetCancelled() != (reason == sandboxd.ExitReasonCanceled) ||
				got.GetTimedOut() != (reason == sandboxd.ExitReasonDeadline) {
				t.Fatalf("process result = (%v, %v), want %v, %v", got, err, want, failure)
			}
		})
	}
}

func TestRejectInconsistentProcessResults(t *testing.T) {
	const exited = v1.ProcessLifecycleState_PROCESS_LIFECYCLE_STATE_EXITED
	const failed = v1.ProcessLifecycleState_PROCESS_LIFECYCLE_STATE_FAILED
	for _, result := range []*v1.ProcessResult{
		nil,
		{State: exited},
		{FinishedAtUnixMs: 1},
		{FinishedAtUnixMs: 1, State: failed},
		{FinishedAtUnixMs: 1, State: failed, Failure: 99},
		{FinishedAtUnixMs: 1, State: exited, Failure: v1.ProcessResult_FAILURE_RUNNER},
		{FinishedAtUnixMs: 1, State: failed, Failure: v1.ProcessResult_FAILURE_OUTPUT_LIMIT},
		{FinishedAtUnixMs: 1, State: exited, OutputTruncated: true},
		{FinishedAtUnixMs: 1, State: exited, TimedOut: true, Cancelled: true},
		{FinishedAtUnixMs: 1, State: exited, TerminatingSignal: 99},
	} {
		if validProcessResult(result) {
			t.Errorf("accepted inconsistent terminal result %v", result)
		}
	}
}
