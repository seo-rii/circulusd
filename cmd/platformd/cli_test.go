//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/controlrpc"
	"github.com/hancomac/circulusd/internal/statebootstrap"
)

// Review 2026-12-02, P-16: -h exited 2 like a usage error, and a stray
// positional argument exited 2 without saying why.
func TestPlatformdHelpSucceedsAndStrayArgumentIsNamed(t *testing.T) {
	for _, test := range []struct {
		arguments []string
		exitCode  int
		stderr    string
	}{
		{arguments: []string{"-h"}, exitCode: 0, stderr: "-allow-uid"},
		{arguments: []string{"--help"}, exitCode: 0, stderr: "-release-manifest"},
		{arguments: []string{"unexpected"}, exitCode: 2, stderr: `platformd: unexpected argument "unexpected"`},
		{arguments: []string{"--allow-uid", "1000", "stray", "more"}, exitCode: 2, stderr: `platformd: unexpected argument "stray"`},
	} {
		t.Run(strings.Join(test.arguments, " "), func(t *testing.T) {
			var stderr bytes.Buffer
			calls := 0
			dependencies := defaultDependencies()
			dependencies.stderr = &stderr
			dependencies.bootstrap = func(context.Context, statebootstrap.Files) (stateRuntime, error) {
				calls++
				return &recordingRuntime{}, nil
			}
			dependencies.listen = func(controlrpc.ServerConfig) (controlServer, error) {
				calls++
				return &recordingServer{}, nil
			}
			if exitCode := execute(context.Background(), test.arguments, dependencies); exitCode != test.exitCode || calls != 0 ||
				!strings.Contains(stderr.String(), test.stderr) {
				t.Fatalf("execute() = %d, calls %d, stderr %q", exitCode, calls, stderr.String())
			}
		})
	}
}

// Review 2026-12-02, P-16: the expected "production graph is not composed
// yet" outcome and a real bootstrap failure logged the same line.
func TestPlatformdTellsTheIncompleteGraphApartFromABootstrapFailure(t *testing.T) {
	for name, test := range map[string]struct {
		err        error
		want, deny string
	}{
		"incomplete": {err: errProductionGraphIncomplete, want: "the production graph is not composed yet", deny: "unavailable"},
		"failure":    {err: errors.New("private bootstrap detail"), want: "platformd: production graph is unavailable", deny: "private"},
	} {
		t.Run(name, func(t *testing.T) {
			var stderr bytes.Buffer
			dependencies := defaultDependencies()
			dependencies.stderr = &stderr
			dependencies.bootstrap = func(context.Context, statebootstrap.Files) (stateRuntime, error) {
				return &recordingRuntime{}, test.err
			}
			dependencies.listen = func(controlrpc.ServerConfig) (controlServer, error) {
				return &recordingServer{}, nil
			}
			if exitCode := execute(context.Background(), []string{"--allow-uid", "1000"}, dependencies); exitCode != 0 ||
				!strings.Contains(stderr.String(), test.want) || strings.Contains(stderr.String(), test.deny) {
				t.Fatalf("execute() = %d, stderr %q", exitCode, stderr.String())
			}
		})
	}
}
