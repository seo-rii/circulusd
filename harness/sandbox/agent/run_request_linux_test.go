//go:build linux

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// sandboxd refuses an opaque id over 256 bytes only at Spawn, after the
// session's sandbox was launched. The agent must refuse such a run as a caller
// mistake (HTTP 400) before it creates or launches any sandbox for it.
func TestRunRejectsOverlongOpaqueIDsBeforeAnySandboxWork(t *testing.T) {
	valid := runRequest{SessionID: "sess_1", TurnID: "turn_1", ToolCallID: "call_1", Code: "pass"}
	for name, mutate := range map[string]func(*runRequest){
		"session-id": func(r *runRequest) { r.SessionID = strings.Repeat("s", maximumSessionIDBytes+1) },
		"turn-id":    func(r *runRequest) { r.TurnID = strings.Repeat("t", maximumOpaqueIDBytes+1) },
		"no-turn-id": func(r *runRequest) { r.TurnID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			request := valid
			mutate(&request)
			// A pool with no launcher plan: any attempt to launch would panic.
			p := &pool{limit: 1, sessions: map[string]*sessionSandbox{}}
			if _, err := p.run(context.Background(), request); !errors.Is(err, errInvalidRequest) {
				t.Fatalf("run() = %v, want %v", err, errInvalidRequest)
			}
			if len(p.sessions) != 0 {
				t.Fatal("a sandbox session was created for a run sandboxd would refuse")
			}
		})
	}
	longest := valid
	longest.SessionID = strings.Repeat("s", maximumSessionIDBytes)
	longest.TurnID = strings.Repeat("t", maximumOpaqueIDBytes)
	if err := validateRunRequest(longest); err != nil {
		t.Fatalf("ids at the bound rejected: %v", err)
	}
	if got := len("lease_" + longest.SessionID); got != maximumOpaqueIDBytes {
		t.Fatalf("longest derived id is %d bytes, want %d", got, maximumOpaqueIDBytes)
	}
}
