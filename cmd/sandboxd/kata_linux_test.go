//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/executor/kata"
	"github.com/hancomac/circulusd/internal/sandboxd"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
)

func TestKataReadsOnlyAnIntactPrivateLiveGrant(t *testing.T) {
	path := filepath.Join(t.TempDir(), "workspace.json")
	grant := kata.GuestWorkspaceGrant{Scope: sandboxrpc.WorkspaceScope{TenantID: "tenant", UserID: "user", SessionID: "session", WorkspaceID: "workspace", Access: "read-only", ProjectionGeneration: 1, AuthorizationGeneration: 1}, DeadlineUnixMS: time.Now().Add(time.Minute).UnixMilli()}
	data, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	read, err := readKataWorkspaceGrant(path)
	if err != nil || read != grant {
		t.Fatalf("read grant: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readKataWorkspaceGrant(path); err == nil {
		t.Fatal("accepted a nonprivate grant")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{bytes.Replace(data, []byte(`"deadlineUnixMs":`), []byte(`"deadlineUnixMs":0,"deadlineUnixMs":`), 1), []byte(`{"scope":{},"deadlineUnixMs":1}`)} {
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readKataWorkspaceGrant(path); err == nil {
			t.Fatal("accepted invalid grant")
		}
	}
}

func TestKataKillFencesWholeGeneration(t *testing.T) {
	for _, signal := range []sandboxd.ProcessSignal{sandboxd.SignalCancel, sandboxd.SignalKill} {
		ctx, cancel := context.WithCancel(t.Context())
		r := kataRunner{sandboxd.NewFakeRunner(), cancel}
		p, err := r.Start(ctx, sandboxd.RunSpec{ExecutablePath: "/bin/tool"})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.SignalGroup(signal); err != nil {
			t.Fatal(err)
		}
		if ctx.Err() == nil {
			t.Fatal("guest generation survived terminal signal")
		}
	}
}
