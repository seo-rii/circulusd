//go:build linux

package main

import (
	"bytes"
	"context"
	"io"
	"slices"
	"testing"

	"github.com/hancomac/circulusd/internal/sandboxd"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
)

// The tool base environment names /scratch as HOME. A sandbox without that
// directory must not hand its tools a HOME that does not exist.
func TestExecuteGivesToolsAnExistingHome(t *testing.T) {
	t.Parallel()

	arguments := []string{
		"--control-socket", "/run/circulusd/control/control.sock",
		"--sandbox-id", testSandboxID,
		"--generation", "7",
		"--backend", "docker",
		"--execution-environment-digest", testExecutionEnvironmentDigest,
		"--protocol-version", "1",
		"--command-manifest-owner-uid", "65534",
		"--allow-client-uid", "65534",
	}
	for _, test := range []struct {
		name        string
		directories []string
		want        []string
	}{
		{name: "scratch mounted", directories: []string{"/scratch", "/workspace"}, want: nil},
		{name: "no scratch", directories: []string{"/workspace"}, want: []string{"HOME=/workspace"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var supervisorConfig sandboxd.Config
			exitCode := execute(context.Background(), arguments, daemonDependencies{
				stderr: io.Discard,
				loadCommands: func(string, uint32) (map[string]string, error) {
					return map[string]string{"echo": "/usr/bin/echo"}, nil
				},
				readNonce: func(context.Context) ([]byte, error) {
					return bytes.Repeat([]byte{0x5a}, launchNonceBytes), nil
				},
				newSupervisor: func(config sandboxd.Config) (*sandboxd.Supervisor, error) {
					supervisorConfig = config
					return sandboxd.NewSupervisor(config)
				},
				listen: func(sandboxrpc.ServerConfig) (daemonServer, error) {
					return &recordingServer{}, nil
				},
				runner:      sandboxd.NewFakeRunner(),
				isDirectory: func(path string) bool { return slices.Contains(test.directories, path) },
			})
			if exitCode != 0 {
				t.Fatalf("execute() = %d, want 0", exitCode)
			}
			if !slices.Equal(supervisorConfig.ToolEnvironment, test.want) {
				t.Fatalf("tool environment overrides = %q, want %q", supervisorConfig.ToolEnvironment, test.want)
			}
		})
	}
}
