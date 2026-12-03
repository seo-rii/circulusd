//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/controlrpc"
)

// Local refusals of the control socket all carry code=unknown; stderr must
// still tell them apart, most of all an owner that is not the expected one.
func TestCapabilitiesCommandNamesWhyTheSocketWasRefused(t *testing.T) {
	directory, err := os.MkdirTemp("/tmp", "pc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	group := uint32(os.Getegid())
	shared := filepath.Join(directory, "platformd.sock")
	server, err := controlrpc.ListenServer(controlrpc.ServerConfig{
		SocketPath:     shared,
		SocketGroupGID: &group,
		AllowedUIDs:    []uint32{uint32(os.Geteuid())},
	})
	if err != nil {
		t.Fatalf("ListenServer() error = %v", err)
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(context.Background()) }()
	t.Cleanup(func() {
		_ = server.Close()
		<-served
	})
	otherUID := strconv.FormatUint(uint64(os.Geteuid())+1, 10)
	groupFlag := strconv.FormatUint(uint64(group), 10)

	tests := []struct {
		name      string
		arguments []string
		want      string
	}{
		{name: "missing socket", arguments: []string{"--socket", filepath.Join(directory, "absent.sock")}, want: "does not exist"},
		{name: "group socket without the group", arguments: []string{"--socket", shared}, want: "needs --socket-group"},
		{name: "unexpected owner", arguments: []string{"--socket", shared, "--socket-group", groupFlag, "--server-uid", otherUID}, want: "not owned by the UID given with --server-uid"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			dependencies := defaultDependencies()
			dependencies.stdout, dependencies.stderr = &stdout, &stderr
			exitCode := execute(context.Background(), append([]string{"capabilities"}, test.arguments...), dependencies)
			if exitCode != 1 || stdout.Len() != 0 {
				t.Fatalf("execute() = %d stdout=%q stderr=%q", exitCode, stdout.String(), stderr.String())
			}
			output := stderr.String()
			if !strings.Contains(output, "query capabilities failed (code=unknown): ") || !strings.Contains(output, test.want) {
				t.Fatalf("stderr = %q, want the cause %q", output, test.want)
			}
			if strings.Contains(output, directory) {
				t.Fatalf("stderr = %q repeats the client's own error text", output)
			}
		})
	}

	var stdout, stderr bytes.Buffer
	dependencies := defaultDependencies()
	dependencies.stdout, dependencies.stderr = &stdout, &stderr
	if exitCode := execute(context.Background(), []string{"capabilities", "--socket", shared, "--socket-group", groupFlag}, dependencies); exitCode != 0 {
		t.Fatalf("execute(matching flags) = %d stderr=%q", exitCode, stderr.String())
	}
}

func TestSubcommandsExplainAnUnexpectedArgument(t *testing.T) {
	for _, subcommand := range []string{"capabilities", "doctor"} {
		t.Run(subcommand, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exitCode := execute(context.Background(), []string{subcommand, "extra"}, commandDependencies{stdout: &stdout, stderr: &stderr})
			if exitCode != 2 || stdout.Len() != 0 {
				t.Fatalf("execute() = %d stdout=%q", exitCode, stdout.String())
			}
			if !strings.Contains(stderr.String(), "platformctl "+subcommand+": unexpected argument") {
				t.Fatalf("stderr = %q, want the unexpected argument named", stderr.String())
			}
		})
	}
}
