//go:build linux

package sandboxrpc

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/sandboxd"
)

type unkernelStartProbe struct {
	*sandboxd.FakeRunner
	deadlines     chan time.Time
	waitForExpiry bool
}

func (r unkernelStartProbe) Start(ctx context.Context, spec sandboxd.RunSpec) (sandboxd.RunningProcess, error) {
	deadline, _ := ctx.Deadline()
	r.deadlines <- deadline
	if r.waitForExpiry {
		<-ctx.Done()
	}
	return r.FakeRunner.Start(ctx, spec)
}

func TestUnkernelEnforcesStartAndWorkspaceDeadlines(t *testing.T) {
	for _, queued := range []bool{false, true} {
		name := "running command expires with workspace"
		if queued {
			name = "queued start expires with dispatch"
		}
		t.Run(name, func(t *testing.T) {
			runner := unkernelStartProbe{sandboxd.NewFakeRunner(), make(chan time.Time, 1), queued}
			server, client := startTestTransportWithRunner(t, runner, func(s *Server) {
				s.handler.backend = v1.ExecutionBackend_EXECUTION_BACKEND_UNKERNEL
			})
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			if err := client.Ready(ctx); err != nil {
				t.Fatal(err)
			}
			request := validSpawnRequest("unkernel-deadline", "unkernel-invocation")
			request.TimeoutMs = 60000
			request.Sandbox.Backend = v1.ExecutionBackend_EXECUTION_BACKEND_UNKERNEL
			request.WorkspaceProtection.Backend = request.Sandbox.Backend
			expires := time.Now().Add(750 * time.Millisecond).Truncate(time.Millisecond)
			if queued {
				request.DispatchPermit.DeadlineUnixMs = uint64(expires.UnixMilli())
			} else {
				request.WorkspaceProtection.ExpiresAtUnixMs = uint64(expires.UnixMilli())
			}
			response, err := client.Spawn(ctx, request)
			select {
			case actual := <-runner.deadlines:
				if !actual.Equal(expires) {
					t.Fatalf("runner start deadline = %v, want %v", actual, expires)
				}
			default:
				t.Fatalf("runner never received request: %v", err)
			}
			if queued {
				if connect.CodeOf(err) != connect.CodeDeadlineExceeded || runner.StartCount() != 0 {
					t.Fatalf("expired start = %v, starts = %d", err, runner.StartCount())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			waited, err := client.Wait(ctx, &v1.WaitProcessRequest{Meta: idempotentMeta("deadline-wait"), Process: response.GetProcess()})
			if err != nil || !waited.GetResult().GetTimedOut() {
				t.Fatalf("workspace expiry did not stop command: %v, %v", waited, err)
			}
		})
	}
}
