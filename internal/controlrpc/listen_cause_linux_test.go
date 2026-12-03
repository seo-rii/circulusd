//go:build linux

package controlrpc

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestListenServerClassifiesSocketSetupFailures(t *testing.T) {
	directory := filepath.Dir(testSocketPath(t))
	allowed := []uint32{uint32(os.Getuid())}

	stale := filepath.Join(directory, "stale.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: stale, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(directory, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o770); err != nil {
		t.Fatal(err)
	}
	noGroup := ^uint32(0)

	tests := []struct {
		name   string
		config ServerConfig
		want   error
	}{
		{name: "existing path", config: ServerConfig{SocketPath: stale, AllowedUIDs: allowed}, want: ErrSocketPathExists},
		{name: "group writable directory", config: ServerConfig{SocketPath: filepath.Join(shared, "control.sock"), AllowedUIDs: allowed}, want: ErrSocketDirectory},
		{name: "missing directory", config: ServerConfig{SocketPath: filepath.Join(directory, "absent", "control.sock"), AllowedUIDs: allowed}, want: ErrSocketDirectory},
		{name: "relative path", config: ServerConfig{SocketPath: "control.sock", AllowedUIDs: allowed}, want: ErrSocketDirectory},
		{name: "no-ID group", config: ServerConfig{SocketPath: filepath.Join(directory, "group.sock"), AllowedUIDs: allowed, SocketGroupGID: &noGroup}, want: ErrSocketGroup},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, err := ListenServer(test.config)
			if err == nil {
				_ = server.Close()
				t.Fatal("ListenServer() succeeded")
			}
			for _, cause := range []error{ErrSocketPathExists, ErrSocketDirectory, ErrSocketGroup} {
				if errors.Is(err, cause) != (cause == test.want) {
					t.Fatalf("errors.Is(%v, %v) = %t", err, cause, errors.Is(err, cause))
				}
			}
		})
	}
}
