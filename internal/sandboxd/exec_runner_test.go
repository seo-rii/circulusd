//go:build unix

package sandboxd_test

import (
	"context"
	"io"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/sandboxd"
)

func TestDevelopmentExecRunnerSmoke(t *testing.T) {
	t.Parallel()

	const shell = "/bin/sh"
	if _, err := os.Stat(shell); err != nil {
		t.Skipf("development shell unavailable: %v", err)
	}
	command, err := sandboxd.ParseCommandName("shell")
	if err != nil {
		t.Fatalf("ParseCommandName() error = %v", err)
	}
	workingDirectory, err := sandboxd.ParseWorkspacePath("")
	if err != nil {
		t.Fatalf("ParseWorkspacePath() error = %v", err)
	}
	supervisor, err := sandboxd.NewSupervisor(sandboxd.Config{
		Authority: sandboxd.LaunchAuthority{
			SandboxID:  "exec-runner-test",
			Generation: 1,
		},
		WorkspaceRoot:     t.TempDir(),
		Commands:          map[string]string{"shell": shell},
		Runner:            sandboxd.NewDevelopmentExecRunner(),
		ReplayLimitBytes:  4096,
		ReplayLimitEvents: 64,
		SubscriberBuffer:  8,
		ReadChunkBytes:    64,
	})
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}
	created, err := supervisor.Spawn(context.Background(), sandboxd.SpawnRequest{
		RequestID:        "exec-request",
		ProcessID:        "exec-process",
		InvocationID:     "exec-invocation",
		Command:          command,
		Arguments:        []string{"-c", "printf stdout; printf stderr >&2"},
		WorkingDirectory: workingDirectory,
		StdinMode:        sandboxd.StdinClosed,
		OutputLimitBytes: 1024,
	})
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	result, err := supervisor.Wait(context.Background(), created.Handle)
	if err != nil {
		t.Fatalf("Wait() error = %v", err)
	}
	if result.Reason != sandboxd.ExitReasonExited || result.ExitCode != 0 {
		t.Fatalf("Wait() = %#v", result)
	}
	attachment, err := supervisor.Attach(context.Background(), created.Handle, 0)
	if err != nil {
		t.Fatalf("Attach() error = %v", err)
	}
	events, streamErr := collectAttachment(t, attachment)
	if streamErr != nil {
		t.Fatalf("attachment error = %v", streamErr)
	}
	var stdout, stderr strings.Builder
	for _, event := range events {
		switch event.Type {
		case sandboxd.EventStdout:
			stdout.Write(event.Data)
		case sandboxd.EventStderr:
			stderr.Write(event.Data)
		}
	}
	if stdout.String() != "stdout" || stderr.String() != "stderr" {
		t.Fatalf("output = stdout %q stderr %q", stdout.String(), stderr.String())
	}
}

func TestDevelopmentExecRunnerDoesNotInheritSupervisorEnvironment(t *testing.T) {
	const shell = "/bin/sh"
	if _, err := os.Stat(shell); err != nil {
		t.Skipf("development shell unavailable: %v", err)
	}
	t.Setenv("CIRCULUSD_SANDBOXD_TEST_SECRET", "must-not-cross-process-boundary")

	command, err := sandboxd.ParseCommandName("shell")
	if err != nil {
		t.Fatalf("ParseCommandName() error = %v", err)
	}
	workingDirectory, err := sandboxd.ParseWorkspacePath("")
	if err != nil {
		t.Fatalf("ParseWorkspacePath() error = %v", err)
	}
	supervisor, err := sandboxd.NewSupervisor(sandboxd.Config{
		Authority: sandboxd.LaunchAuthority{
			SandboxID:  "exec-runner-environment-test",
			Generation: 1,
		},
		WorkspaceRoot:     t.TempDir(),
		Commands:          map[string]string{"shell": shell},
		Runner:            sandboxd.NewDevelopmentExecRunner(),
		ReplayLimitBytes:  4096,
		ReplayLimitEvents: 64,
		SubscriberBuffer:  8,
		ReadChunkBytes:    64,
	})
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}
	created, err := supervisor.Spawn(context.Background(), sandboxd.SpawnRequest{
		RequestID:        "environment-request",
		ProcessID:        "environment-process",
		InvocationID:     "environment-invocation",
		Command:          command,
		Arguments:        []string{"-c", `printf %s "$CIRCULUSD_SANDBOXD_TEST_SECRET"`},
		WorkingDirectory: workingDirectory,
		StdinMode:        sandboxd.StdinClosed,
		OutputLimitBytes: 1024,
	})
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	if _, err := supervisor.Wait(context.Background(), created.Handle); err != nil {
		t.Fatalf("Wait() error = %v", err)
	}
	attachment, err := supervisor.Attach(context.Background(), created.Handle, 0)
	if err != nil {
		t.Fatalf("Attach() error = %v", err)
	}
	events, streamErr := collectAttachment(t, attachment)
	if streamErr != nil {
		t.Fatalf("attachment error = %v", streamErr)
	}
	for _, event := range events {
		if event.Type == sandboxd.EventStdout && len(event.Data) != 0 {
			t.Fatalf("development child inherited supervisor environment: %q", event.Data)
		}
	}
}

// A tool starts with the documented base environment: never an empty one,
// and never the supervisor's own.
func TestDevelopmentExecRunnerProvidesBaseEnvironment(t *testing.T) {
	const envCommand = "/usr/bin/env"
	if _, err := os.Stat(envCommand); err != nil {
		t.Skipf("development env command unavailable: %v", err)
	}
	t.Setenv("CIRCULUSD_SANDBOXD_TEST_SECRET", "must-not-cross-process-boundary")

	got := runDevelopmentRunner(t, sandboxd.RunSpec{
		ExecutablePath:   envCommand,
		WorkingDirectory: t.TempDir(),
		StdinMode:        sandboxd.StdinClosed,
	})
	want := []string{
		"HOME=/scratch",
		"LANG=C.UTF-8",
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"TMPDIR=/tmp",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("tool environment = %q, want %q", got, want)
	}
	if base := sandboxd.ToolBaseEnvironment(); strings.Join(base, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ToolBaseEnvironment() = %q, want %q", base, want)
	}
}

func TestDevelopmentExecRunnerAppliesEnvironmentOverrides(t *testing.T) {
	const envCommand = "/usr/bin/env"
	if _, err := os.Stat(envCommand); err != nil {
		t.Skipf("development env command unavailable: %v", err)
	}
	got := runDevelopmentRunner(t, sandboxd.RunSpec{
		ExecutablePath:   envCommand,
		WorkingDirectory: t.TempDir(),
		StdinMode:        sandboxd.StdinClosed,
		Environment:      []string{"HOME=/workspace", "EXTRA=value=with=equals"},
	})
	want := []string{
		"EXTRA=value=with=equals",
		"HOME=/workspace",
		"LANG=C.UTF-8",
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"TMPDIR=/tmp",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("tool environment = %q, want %q", got, want)
	}
}

func TestDevelopmentExecRunnerRejectsMalformedEnvironment(t *testing.T) {
	for _, environment := range [][]string{
		{""}, {"NOVALUE"}, {"=value"}, {"NUL\x00=value"}, {"VALUE=has\x00nul"}, {"A=1", "A=2"},
	} {
		process, err := sandboxd.NewDevelopmentExecRunner().Start(context.Background(), sandboxd.RunSpec{
			ExecutablePath:   "/bin/true",
			WorkingDirectory: t.TempDir(),
			StdinMode:        sandboxd.StdinClosed,
			Environment:      environment,
		})
		if err == nil {
			process.Wait()
			process.Release()
			t.Fatalf("Start(environment %q) succeeded, want rejection", environment)
		}
	}
}

// runDevelopmentRunner runs spec to completion and returns its sorted stdout
// lines.
func runDevelopmentRunner(t *testing.T, spec sandboxd.RunSpec) []string {
	t.Helper()
	process, err := sandboxd.NewDevelopmentExecRunner().Start(context.Background(), spec)
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	_ = process.Stdin().Close()
	stdout, readErr := io.ReadAll(process.Stdout())
	_, _ = io.Copy(io.Discard, process.Stderr())
	result := process.Wait()
	process.Release()
	if readErr != nil || result.ExitCode != 0 || result.Error != "" {
		t.Fatalf("process result = %#v, read error %v", result, readErr)
	}
	lines := strings.Split(strings.TrimSuffix(string(stdout), "\n"), "\n")
	if len(stdout) == 0 {
		lines = nil
	}
	sort.Strings(lines)
	return lines
}
