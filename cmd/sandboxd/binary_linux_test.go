//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/sandboxrpc"
)

// sandboxdMainEnvironment makes the test binary run sandboxd's main, so the
// tests below exercise the real flag parsing, dependencies and runner wiring.
const sandboxdMainEnvironment = "CIRCULUSD_SANDBOXD_TEST_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(sandboxdMainEnvironment) == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

type sandboxdProcess struct {
	cmd        *exec.Cmd
	stderr     *bytes.Buffer
	socketPath string
	nonce      []byte
	exited     chan error
}

// startSandboxd launches the real sandboxd main with a sealed manifest, a
// private control socket and a launch nonce on fd 3.
func startSandboxd(t *testing.T, extra ...string) *sandboxdProcess {
	t.Helper()
	directory, err := os.MkdirTemp("", "sbd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	control := filepath.Join(directory, "control")
	if err := os.Mkdir(control, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(control, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(directory, "commands.json")
	if err := os.WriteFile(manifest, []byte(`{"schemaVersion":1,"commands":[{"name":"shell","path":"/bin/sh"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	owner := os.Getuid()
	if owner == 0 {
		// The manifest owner may not be root.
		owner = 65534
		if err := os.Chown(manifest, owner, owner); err != nil {
			t.Fatal(err)
		}
	}
	nonce := bytes.Repeat([]byte{0x5a}, launchNonceBytes)
	nonceReader, nonceWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nonceWriter.Write(nonce); err != nil {
		t.Fatal(err)
	}
	_ = nonceWriter.Close()
	process := &sandboxdProcess{
		stderr:     &bytes.Buffer{},
		socketPath: filepath.Join(control, "c.sock"),
		nonce:      nonce,
		exited:     make(chan error, 1),
	}
	arguments := append([]string{
		"--control-socket", process.socketPath,
		"--command-manifest", manifest,
		"--command-manifest-owner-uid", fmt.Sprint(owner),
		"--sandbox-id", testSandboxID,
		"--generation", "7",
		"--backend", "nsjail",
		"--execution-environment-digest", testExecutionEnvironmentDigest,
		"--protocol-version", "1",
		"--allow-client-uid", fmt.Sprint(os.Geteuid()),
	}, extra...)
	process.cmd = exec.Command(os.Args[0], arguments...)
	process.cmd.Env = append(os.Environ(), sandboxdMainEnvironment+"=1")
	process.cmd.Stderr = process.stderr
	process.cmd.ExtraFiles = []*os.File{nonceReader}
	if err := process.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = nonceReader.Close()
	go func() { process.exited <- process.cmd.Wait() }()
	t.Cleanup(func() {
		_ = process.cmd.Process.Kill()
		<-process.exited
	})
	return process
}

// awaitSocket waits until sandboxd serves its socket, or reports its exit.
func (process *sandboxdProcess) awaitSocket(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; {
		if info, err := os.Lstat(process.socketPath); err == nil && info.Mode().Perm() == 0o600 {
			return
		}
		select {
		case err := <-process.exited:
			process.exited <- err
			t.Fatalf("sandboxd exited (%v) before serving: %s", err, process.stderr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("sandboxd did not open its control socket: %s", process.stderr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// awaitExit returns sandboxd's exit code.
func (process *sandboxdProcess) awaitExit(t *testing.T) int {
	t.Helper()
	select {
	case err := <-process.exited:
		process.exited <- err
		var exitError *exec.ExitError
		if errors.As(err, &exitError) {
			return exitError.ExitCode()
		}
		if err != nil {
			t.Fatalf("wait for sandboxd: %v", err)
		}
		return 0
	case <-time.After(10 * time.Second):
		t.Fatalf("sandboxd did not exit: %s", process.stderr)
		return -1
	}
}

// The binary with --process-cgroup-root builds the per-process cgroup runner
// against a delegated cgroup v2 directory and serves (review 2026-12-02, X-12).
func TestSandboxdBinaryServesWithProcessCgroupRoot(t *testing.T) {
	t.Parallel()

	root := delegatedTestCgroupRoot(t)
	process := startSandboxd(t, "--process-cgroup-root", root)
	process.awaitSocket(t)
	client, err := sandboxrpc.NewClient(sandboxrpc.ClientConfig{
		SocketPath: process.socketPath, ServerUID: uint32(os.Geteuid()),
		SandboxID: []byte(testSandboxID), SandboxGeneration: 7, OneTimeNonce: process.nonce,
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.Ready(ctx); err != nil {
		t.Fatalf("Ready() error = %v; stderr: %s", err, process.stderr)
	}
	// The runner proved delegation with a probe cgroup and removed it.
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			t.Fatalf("process cgroup %q remained after startup", entry.Name())
		}
	}
	if err := process.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code := process.awaitExit(t); code != 0 {
		t.Fatalf("sandboxd exit code = %d, want 0; stderr: %s", code, process.stderr)
	}
}

// Without a usable cgroup v2 root the binary refuses to start rather than
// fall back to process-group containment.
func TestSandboxdBinaryFailsClosedWithoutCgroupRoot(t *testing.T) {
	t.Parallel()

	process := startSandboxd(t, "--process-cgroup-root", t.TempDir())
	if code := process.awaitExit(t); code != 1 {
		t.Fatalf("sandboxd exit code = %d, want 1; stderr: %s", code, process.stderr)
	}
	if !strings.Contains(process.stderr.String(), "per-process cgroup containment") {
		t.Fatalf("stderr = %q, want the containment failure", process.stderr)
	}
	if _, err := os.Lstat(process.socketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control socket after refused start: %v, want none", err)
	}
}

// delegatedTestCgroupRoot creates an empty cgroup v2 directory beneath the
// test process's own cgroup, skipping when the host does not delegate one.
func delegatedTestCgroupRoot(t *testing.T) string {
	t.Helper()
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skipf("read /proc/self/cgroup: %v", err)
	}
	ownPath := ""
	for _, line := range strings.Split(string(membership), "\n") {
		if path, found := strings.CutPrefix(line, "0::"); found {
			ownPath = path
		}
	}
	mountPoint := ""
	mounts, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		t.Skipf("read /proc/self/mountinfo: %v", err)
	}
	scanner := bufio.NewScanner(mounts)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		for index, field := range fields {
			if field == "-" && index+1 < len(fields) && fields[index+1] == "cgroup2" && len(fields) > 4 && fields[3] == "/" {
				mountPoint = fields[4]
			}
		}
	}
	_ = mounts.Close()
	if ownPath == "" || mountPoint == "" {
		t.Skip("no cgroup v2 hierarchy is mounted for the test process")
	}
	root := filepath.Join(mountPoint, ownPath, fmt.Sprintf("circulusd-sandboxd-binary-test-%d-%s", os.Getpid(), strings.ReplaceAll(t.Name(), "/", "-")))
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Skipf("cgroup v2 is not delegated to the test process: %v", err)
	}
	t.Cleanup(func() {
		for deadline := time.Now().Add(5 * time.Second); os.Remove(root) != nil && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
	})
	if _, err := os.Stat(filepath.Join(root, "cgroup.kill")); err != nil {
		t.Skipf("cgroup v2 has no cgroup.kill: %v", err)
	}
	return root
}
