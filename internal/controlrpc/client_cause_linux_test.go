//go:build linux

package controlrpc

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestNewClientClassifiesTheSocketItRefuses(t *testing.T) {
	group := uint32(os.Getegid())
	server := startTestServer(t, ServerConfig{
		SocketPath:     testSocketPath(t),
		SocketGroupGID: &group,
		AllowedUIDs:    []uint32{uint32(os.Getuid())},
	})
	otherUID := uint32(os.Geteuid()) + 1
	otherGroup := group + 1
	linked := filepath.Join(filepath.Dir(server.SocketPath()), "linked.sock")
	if err := os.Symlink(server.SocketPath(), linked); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		config ClientConfig
		want   error
	}{
		{name: "absent", config: ClientConfig{SocketPath: filepath.Join(filepath.Dir(server.SocketPath()), "absent.sock")}, want: ErrClientSocketNotFound},
		{name: "absent directory", config: ClientConfig{SocketPath: filepath.Join(filepath.Dir(server.SocketPath()), "absent", "control.sock")}, want: ErrClientSocketNotFound},
		{name: "group socket, no expected group", config: ClientConfig{SocketPath: server.SocketPath()}, want: ErrClientSocketAccess},
		{name: "group socket, another expected group", config: ClientConfig{SocketPath: server.SocketPath(), SocketGroupGID: &otherGroup}, want: ErrClientSocketAccess},
		{name: "another expected owner", config: ClientConfig{SocketPath: server.SocketPath(), SocketGroupGID: &group, ExpectedServerUID: &otherUID}, want: ErrClientServerOwner},
		{name: "not a socket", config: ClientConfig{SocketPath: linked, SocketGroupGID: &group}, want: ErrClientSocketUntrusted},
	}
	causes := []error{ErrClientSocketNotFound, ErrClientSocketAccess, ErrClientServerOwner, ErrClientSocketUntrusted}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, err := NewClient(test.config)
			if err == nil {
				_ = client.Close()
				t.Fatal("NewClient() accepted the socket")
			}
			for _, cause := range causes {
				if errors.Is(err, cause) != (cause == test.want) {
					t.Fatalf("errors.Is(%v, %v) = %t", err, cause, errors.Is(err, cause))
				}
			}
		})
	}

	client, err := NewClient(ClientConfig{SocketPath: server.SocketPath(), SocketGroupGID: &group})
	if err != nil {
		t.Fatalf("NewClient(matching expectations) error = %v", err)
	}
	_ = client.Close()
}
