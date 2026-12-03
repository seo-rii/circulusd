//go:build linux

package controlrpc

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// A restarted instance may bind the control path while the previous instance
// is still shutting down, for example after a wrapper removed the socket file
// it took for stale. The old instance must then leave the path alone.
func TestServerCloseLeavesReplacementSocketInPlace(t *testing.T) {
	socketPath := testSocketPath(t)
	config := ServerConfig{SocketPath: socketPath, AllowedUIDs: []uint32{uint32(os.Getuid())}}
	previous, err := ListenServer(config)
	if err != nil {
		t.Fatalf("ListenServer(previous) error = %v", err)
	}
	previousServed := make(chan error, 1)
	go func() { previousServed <- previous.Serve(context.Background()) }()

	if err := os.Remove(socketPath); err != nil {
		t.Fatal(err)
	}
	replacement := startTestServer(t, config)

	if err := previous.Close(); err != nil {
		t.Fatalf("previous.Close() error = %v", err)
	}
	select {
	case err := <-previousServed:
		if err != nil {
			t.Fatalf("previous.Serve() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("previous.Serve() did not stop")
	}

	if _, err := os.Lstat(replacement.SocketPath()); err != nil {
		t.Fatalf("replacement socket after the previous instance closed: %v", err)
	}
	client, err := NewClient(ClientConfig{SocketPath: socketPath})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := client.GetCapabilities(ctx); err != nil {
		t.Fatalf("GetCapabilities() against the replacement error = %v", err)
	}
}

func TestServerCloseRemovesItsOwnSocket(t *testing.T) {
	socketPath := testSocketPath(t)
	server, err := ListenServer(ServerConfig{SocketPath: socketPath, AllowedUIDs: []uint32{uint32(os.Getuid())}})
	if err != nil {
		t.Fatalf("ListenServer() error = %v", err)
	}
	if err := server.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if _, err := os.Lstat(socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket after Close(): %v, want it removed", err)
	}
}
