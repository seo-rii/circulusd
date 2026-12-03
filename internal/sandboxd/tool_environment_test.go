package sandboxd_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/hancomac/circulusd/internal/sandboxd"
)

// Launch-time tool environment overrides reach every process the supervisor
// starts; a request cannot supply any.
func TestSupervisorPassesLaunchToolEnvironmentToRunner(t *testing.T) {
	t.Parallel()

	runner := sandboxd.NewFakeRunner()
	supervisor, err := sandboxd.NewSupervisor(sandboxd.Config{
		Authority:         sandboxd.LaunchAuthority{SandboxID: "sandbox-test", Generation: 7},
		WorkspaceRoot:     "/trusted/workspace",
		Commands:          map[string]string{"tool": "/trusted/bin/tool"},
		ToolEnvironment:   []string{"HOME=/trusted/workspace"},
		Runner:            runner,
		ReplayLimitBytes:  4096,
		ReplayLimitEvents: 128,
		SubscriberBuffer:  16,
		ReadChunkBytes:    64,
	})
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}
	if _, err := supervisor.Spawn(context.Background(), validSpawnRequest(t)); err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	process := nextFakeProcess(t, runner)
	defer process.Complete(sandboxd.RunResult{ExitCode: 0})
	if got := process.Spec().Environment; !slices.Equal(got, []string{"HOME=/trusted/workspace"}) {
		t.Fatalf("runner environment overrides = %q, want the launch-time HOME", got)
	}
}

func TestNewSupervisorRejectsMalformedToolEnvironment(t *testing.T) {
	t.Parallel()

	for _, environment := range [][]string{
		{"HOME"},
		{"=value"},
		{"HOME=/a", "HOME=/b"},
		{"HOME=/a\x00b"},
	} {
		_, err := sandboxd.NewSupervisor(sandboxd.Config{
			Authority:         sandboxd.LaunchAuthority{SandboxID: "sandbox-test", Generation: 7},
			WorkspaceRoot:     "/trusted/workspace",
			ToolEnvironment:   environment,
			Runner:            sandboxd.NewFakeRunner(),
			ReplayLimitBytes:  4096,
			ReplayLimitEvents: 128,
			SubscriberBuffer:  16,
			ReadChunkBytes:    64,
		})
		if !errors.Is(err, sandboxd.ErrInvalidConfig) {
			t.Fatalf("NewSupervisor(tool environment %q) error = %v, want ErrInvalidConfig", environment, err)
		}
	}
}
