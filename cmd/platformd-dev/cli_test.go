//go:build linux

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/controlrpc"
	"github.com/hancomac/circulusd/internal/platformdaemon"
)

// Review 2026-12-02, P-16: -h exited 2 like a usage error, and a stray
// positional argument exited 2 without saying why.
func TestPlatformdDevHelpSucceedsAndStrayArgumentIsNamed(t *testing.T) {
	for _, test := range []struct {
		arguments []string
		exitCode  int
		stderr    string
	}{
		{arguments: []string{"-h"}, exitCode: 0, stderr: "-listen"},
		{arguments: []string{"--help"}, exitCode: 0, stderr: "-socket"},
		{arguments: []string{"unexpected"}, exitCode: 2, stderr: `platformd-dev: unexpected argument "unexpected"`},
	} {
		t.Run(strings.Join(test.arguments, " "), func(t *testing.T) {
			var stderr bytes.Buffer
			calls := 0
			dependencies := defaultDevelopmentDependencies()
			dependencies.stderr = &stderr
			dependencies.bootstrap = func(context.Context) (platformdaemon.Runtime, error) {
				calls++
				return nil, nil
			}
			dependencies.listenControl = func(controlrpc.ServerConfig) (platformdaemon.Server, error) {
				calls++
				return nil, nil
			}
			if exitCode := executeDevelopment(context.Background(), test.arguments, dependencies); exitCode != test.exitCode || calls != 0 ||
				!strings.Contains(stderr.String(), test.stderr) {
				t.Fatalf("executeDevelopment() = %d, calls %d, stderr %q", exitCode, calls, stderr.String())
			}
		})
	}
}
