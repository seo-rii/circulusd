//go:build linux

package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// sandboxd binds its control socket before it restricts it to mode 0600, and
// the client rejects any other mode. A socket seen in between is not ready.
func TestControlSocketReadyWaitsForPrivateMode(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	path := filepath.Join(directory, "control.sock")
	if controlSocketReady(path) {
		t.Fatal("missing socket reported ready")
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if controlSocketReady(path) {
		t.Fatal("socket bound but not yet restricted to 0600 reported ready")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if !controlSocketReady(path) {
		t.Fatal("mode 0600 socket not reported ready")
	}
	regular := filepath.Join(directory, "regular")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if controlSocketReady(regular) {
		t.Fatal("regular file reported ready")
	}
}
