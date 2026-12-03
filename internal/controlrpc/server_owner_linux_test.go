//go:build linux

package controlrpc

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
)

func TestSocketAncestorsMustNotBeRearrangeableByOthers(t *testing.T) {
	const serverUID, clientUID, strangerUID = uint32(2000), uint32(3000), uint32(4000)
	tests := []struct {
		name   string
		owner  uint32
		mode   os.FileMode
		accept bool
	}{
		{name: "root owned", owner: 0, mode: os.ModeDir | 0o755, accept: true},
		{name: "server owned", owner: serverUID, mode: os.ModeDir | 0o750, accept: true},
		{name: "client owned", owner: clientUID, mode: os.ModeDir | 0o700, accept: true},
		{name: "sticky world writable", owner: 0, mode: os.ModeDir | os.ModeSticky | 0o777, accept: true},
		{name: "owned by another user", owner: strangerUID, mode: os.ModeDir | 0o755},
		{name: "group writable", owner: 0, mode: os.ModeDir | 0o775},
		{name: "other writable", owner: serverUID, mode: os.ModeDir | 0o757},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := checkSocketAncestor("/run/example", test.owner, test.mode, serverUID, clientUID)
			if test.accept && err != nil {
				t.Fatalf("checkSocketAncestor() error = %v", err)
			}
			if !test.accept && err == nil {
				t.Fatal("checkSocketAncestor() accepted the ancestor")
			}
		})
	}
}

// A client refuses a control socket below a directory in which other users
// may rename entries: they could move the real socket directory away and put
// their own in its place.
func TestClientRefusesSocketBelowAnAncestorOthersCanRearrange(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "cr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	shared := filepath.Join(base, "shared")
	directory := filepath.Join(shared, "daemon")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, ServerConfig{
		SocketPath:  filepath.Join(directory, "control.sock"),
		AllowedUIDs: []uint32{uint32(os.Getuid())},
	})

	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(ClientConfig{SocketPath: server.SocketPath()}); err == nil ||
		!strings.Contains(err.Error(), "ancestor") {
		t.Fatalf("NewClient() below a world-writable ancestor error = %v, want an ancestor refusal", err)
	}

	if err := os.Chmod(shared, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(ClientConfig{SocketPath: server.SocketPath()})
	if err != nil {
		t.Fatalf("NewClient() below a sticky ancestor error = %v", err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := client.GetCapabilities(ctx); err != nil {
		t.Fatalf("GetCapabilities() error = %v", err)
	}
}

const lookAlikeServerEnvironment = "CONTROLRPC_LOOK_ALIKE_SOCKET"

// TestLookAlikeServerHelper serves an AGENTD control socket as whichever UID
// the parent test started it under. It does nothing on its own.
func TestLookAlikeServerHelper(t *testing.T) {
	socketPath := os.Getenv(lookAlikeServerEnvironment)
	if socketPath == "" {
		t.Skip("helper process for TestClientAcceptsOnlyANamedOwnOrRootServer")
	}
	server, err := ListenServer(ServerConfig{
		SocketPath:         socketPath,
		PeerUIDAuthorities: []PeerUIDAuthority{{UID: 0, Peer: v1.ProtocolPeer_PROTOCOL_PEER_PLATFORMCTL}},
		ServerPeer:         v1.ProtocolPeer_PROTOCOL_PEER_AGENTD,
		Capabilities: []*v1.CapabilityStatus{{
			Name:         "control.protocol",
			Availability: v1.CapabilityAvailability_CAPABILITY_AVAILABILITY_AVAILABLE,
		}},
	})
	if err != nil {
		fmt.Fprintf(os.Stdout, "listen-error: %v\n", err)
		os.Exit(2)
	}
	go func() { _ = server.Serve(context.Background()) }()
	fmt.Fprintln(os.Stdout, "ready")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	_ = server.Close()
	os.Exit(0)
}

// TestClientAcceptsOnlyANamedOwnOrRootServer runs a real server under another
// UID. A root client that was not told which UID serves the socket must not
// take that server's word for its role; naming the UID admits it, and naming
// another UID refuses it.
func TestClientAcceptsOnlyANamedOwnOrRootServer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("running a server under another UID requires root")
	}
	const serverUID, otherUID = 47121, 47122
	directory, err := os.MkdirTemp("/tmp", "cr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chown(directory, serverUID, serverUID); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(directory, "agentd.sock")

	command := exec.Command(copyTestBinary(t), "-test.run=^TestLookAlikeServerHelper$", "-test.count=1")
	command.Env = []string{lookAlikeServerEnvironment + "=" + socketPath}
	command.Dir = "/"
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: serverUID, Gid: serverUID}}
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = command.Wait()
	})
	if line, _ := bufio.NewReader(stdout).ReadString('\n'); line != "ready\n" {
		t.Fatalf("helper did not start: %q", line)
	}

	config := ClientConfig{SocketPath: socketPath, ExpectedServerPeer: v1.ProtocolPeer_PROTOCOL_PEER_AGENTD}
	if _, err := NewClient(config); err == nil || !strings.Contains(err.Error(), "name the expected server UID") {
		t.Fatalf("NewClient(no expected UID) error = %v, want the unnamed owner refused", err)
	}

	other := uint32(otherUID)
	config.ExpectedServerUID = &other
	if _, err := NewClient(config); err == nil {
		t.Fatal("NewClient() accepted a socket owned by another UID than the expected one")
	}

	named := uint32(serverUID)
	config.ExpectedServerUID = &named
	client, err := NewClient(config)
	if err != nil {
		t.Fatalf("NewClient(expected UID) error = %v", err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.GetCapabilities(ctx); err != nil {
		t.Fatalf("GetCapabilities() from the named server error = %v", err)
	}
}
