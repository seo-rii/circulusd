//go:build linux

package main

import (
	"context"
	"testing"
)

// A session's sandbox is not relaunched, and its /workspace not reset, just
// because the generation has served many idempotency-keyed RPCs: sandboxd
// expires its receipts.
func TestPoolKeepsGenerationRegardlessOfKeyedRPCCount(t *testing.T) {
	fixture := newHarnessTransport(t)
	client := fixture.client(t)
	if err := client.handshake(context.Background()); err != nil {
		t.Fatal(err)
	}
	sandboxes := newPool(&launcherPlan{options: launchOptions{maxSessions: 1, ledgerBudget: 3}})
	session := &sessionSandbox{sessionID: "session-budget", sandboxID: fixture.inst.ID, generation: fixture.inst.Generation}
	session.exec = newExecutor(client, fixture.inst, "nsjail", fixture.environment)
	original := session.exec
	// More keyed RPCs than the old default budget and sandboxd's ledger size.
	session.exec.keyed = 5000

	var note string
	session.mu.Lock()
	exec, err := sandboxes.ensure(session, &note)
	session.mu.Unlock()
	if err != nil {
		t.Fatalf("ensure() error = %v, want the running generation kept", err)
	}
	if exec != original || session.exec != original || session.generation != fixture.inst.Generation || note != "" {
		t.Fatalf("ensure() rotated the sandbox (generation %d, note %q), want generation %d untouched", session.generation, note, fixture.inst.Generation)
	}
	if err := client.handshake(context.Background()); err != nil {
		t.Fatalf("the generation's client was closed: %v", err)
	}
}
