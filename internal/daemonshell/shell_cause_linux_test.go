//go:build linux

package daemonshell

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The operator must be able to tell from stderr which precondition of the
// control socket failed; the three cases used to print the same line.
func TestExecuteNamesWhyTheControlSocketCouldNotBeOpened(t *testing.T) {
	directory, err := os.MkdirTemp("/tmp", "ds-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })

	stale := filepath.Join(directory, "agentd.sock")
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

	uid := "0"
	tests := []struct {
		name   string
		socket string
		want   string
		others []string
	}{
		{
			name: "stale socket", socket: stale,
			want:   "the socket path already exists",
			others: []string{"socket directory", "socket group"},
		},
		{
			name: "group writable directory", socket: filepath.Join(shared, "agentd.sock"),
			want:   "the socket directory is missing",
			others: []string{"already exists", "socket group"},
		},
		{
			name: "missing directory", socket: filepath.Join(directory, "absent", "agentd.sock"),
			want:   "the socket directory is missing",
			others: []string{"already exists", "socket group"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stderr bytes.Buffer
			exitCode := Execute(context.Background(),
				[]string{"--socket", test.socket, "--allow-platformctl-uid", uid},
				AgentdProfile(), DefaultDependencies(&stderr))
			if exitCode != 1 {
				t.Fatalf("Execute() = %d, want 1; stderr=%q", exitCode, stderr.String())
			}
			output := stderr.String()
			if !strings.HasPrefix(output, "agentd: diagnostic control socket is unavailable: ") ||
				!strings.Contains(output, test.want) {
				t.Fatalf("stderr = %q, want the cause %q", output, test.want)
			}
			for _, other := range test.others {
				if strings.Contains(output, other) {
					t.Fatalf("stderr = %q names an unrelated cause %q", output, other)
				}
			}
			if strings.Contains(output, directory) {
				t.Fatalf("stderr = %q repeats the listener's own error text", output)
			}
		})
	}
}

func TestExecuteExplainsAnUnexpectedArgument(t *testing.T) {
	var stderr bytes.Buffer
	exitCode := Execute(context.Background(), []string{"--allow-platformctl-uid", "1", "extra"},
		AgentdProfile(), Dependencies{Stderr: &stderr, Listen: func(context.Context, ListenerConfig) (Server, error) {
			t.Fatal("an invalid command line reached the listener")
			return nil, nil
		}})
	if exitCode != 2 {
		t.Fatalf("Execute() = %d, want 2", exitCode)
	}
	if !strings.Contains(stderr.String(), "agentd: unexpected argument") {
		t.Fatalf("stderr = %q, want the unexpected argument named", stderr.String())
	}
}
