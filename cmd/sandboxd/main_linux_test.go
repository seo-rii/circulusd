//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/sandboxd"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
	"golang.org/x/sys/unix"
)

const (
	testSandboxID                  = "sandbox_AAAAAAAAAAAAAAAAAAAAAAAAAA"
	testExecutionEnvironmentDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func TestExecuteServesLaunchAuthorityAndFencesOnExit(t *testing.T) {
	t.Parallel()

	nonce := bytes.Repeat([]byte{0x5a}, launchNonceBytes)
	runner := sandboxd.NewFakeRunner()
	server := &recordingServer{}
	var supervisor *sandboxd.Supervisor
	var supervisorConfig sandboxd.Config
	var transportConfig sandboxrpc.ServerConfig
	var observedNonce []byte
	dependencies := daemonDependencies{
		stderr: io.Discard,
		readNonce: func(context.Context) ([]byte, error) {
			return append([]byte(nil), nonce...), nil
		},
		loadCommands: func(path string, ownerUID uint32) (map[string]string, error) {
			if path != "/etc/circulusd/commands.json" {
				t.Fatalf("command manifest path = %q", path)
			}
			if ownerUID != 65534 {
				t.Fatalf("command manifest owner UID = %d", ownerUID)
			}
			return map[string]string{"echo": "/usr/bin/echo"}, nil
		},
		newSupervisor: func(config sandboxd.Config) (*sandboxd.Supervisor, error) {
			supervisorConfig = config
			created, err := sandboxd.NewSupervisor(config)
			supervisor = created
			return created, err
		},
		listen: func(config sandboxrpc.ServerConfig) (daemonServer, error) {
			transportConfig = config
			observedNonce = append([]byte(nil), config.OneTimeNonce...)
			return server, nil
		},
		runner: runner,
	}

	exitCode := execute(context.Background(), []string{
		"--control-socket", "/run/circulusd/control/control.sock",
		"--sandbox-id", testSandboxID,
		"--generation", "7",
		"--backend", "nsjail",
		"--execution-environment-digest", testExecutionEnvironmentDigest,
		"--protocol-version", "1",
		"--command-manifest-owner-uid", "65534",
		"--allow-client-uid", "65534",
	}, dependencies)
	if exitCode != 0 {
		t.Fatalf("execute() = %d, want 0", exitCode)
	}
	if supervisorConfig.Authority != (sandboxd.LaunchAuthority{SandboxID: testSandboxID, Generation: 7}) {
		t.Fatalf("supervisor authority = %#v", supervisorConfig.Authority)
	}
	if supervisorConfig.WorkspaceRoot != "/workspace" || supervisorConfig.Runner != runner ||
		supervisorConfig.Commands["echo"] != "/usr/bin/echo" {
		t.Fatalf("supervisor config = %#v", supervisorConfig)
	}
	if transportConfig.SocketPath != "/run/circulusd/control/control.sock" ||
		transportConfig.SandboxGeneration != 7 || string(transportConfig.SandboxID) != testSandboxID ||
		transportConfig.Backend != v1.ExecutionBackend_EXECUTION_BACKEND_NSJAIL ||
		!bytes.Equal(transportConfig.ExecutionEnvironmentDigest, bytes.Repeat([]byte{0xaa}, 32)) ||
		len(transportConfig.AllowedClientUIDs) != 1 || transportConfig.AllowedClientUIDs[0] != 65534 ||
		transportConfig.Supervisor != supervisor {
		t.Fatalf("transport config = %#v", transportConfig)
	}
	if !bytes.Equal(observedNonce, nonce) {
		t.Fatalf("listen nonce = %x", observedNonce)
	}
	if !allZero(transportConfig.OneTimeNonce) {
		t.Fatal("execute retained the launch nonce after listener construction")
	}
	if server.serves != 1 || server.closes != 1 {
		t.Fatalf("server lifecycle = serves:%d closes:%d", server.serves, server.closes)
	}
	if authority := supervisor.LaunchAuthority(); authority.Generation != 8 {
		t.Fatalf("shutdown fence generation = %d, want 8", authority.Generation)
	}
}

func TestExecuteRejectsInvalidLaunchArgumentsBeforeReadingAuthority(t *testing.T) {
	t.Parallel()

	valid := []string{
		"--control-socket", "/run/circulusd/control/control.sock",
		"--sandbox-id", testSandboxID,
		"--generation", "7",
		"--backend", "nsjail",
		"--execution-environment-digest", testExecutionEnvironmentDigest,
		"--protocol-version", "1",
		"--command-manifest-owner-uid", "65534",
		"--allow-client-uid", "65534",
	}
	withoutFlag := func(name string) []string {
		result := make([]string, 0, len(valid)-2)
		for index := 0; index < len(valid); index += 2 {
			if valid[index] != name {
				result = append(result, valid[index], valid[index+1])
			}
		}
		return result
	}
	replaceFlag := func(name, value string) []string {
		result := append([]string(nil), valid...)
		for index := 0; index < len(result); index += 2 {
			if result[index] == name {
				result[index+1] = value
				return result
			}
		}
		t.Fatalf("test flag %q not found", name)
		return nil
	}
	tests := []struct {
		name      string
		arguments []string
	}{
		{name: "missing sandbox ID", arguments: withoutFlag("--sandbox-id")},
		{name: "invalid sandbox ID", arguments: replaceFlag("--sandbox-id", "sandbox-alpha")},
		{name: "zero generation", arguments: replaceFlag("--generation", "0")},
		{name: "noncanonical generation", arguments: replaceFlag("--generation", "07")},
		{name: "missing backend", arguments: withoutFlag("--backend")},
		{name: "gvisor requires its own runtime profile", arguments: replaceFlag("--backend", "gvisor")},
		{name: "gvisor profile cannot select the local runner", arguments: append(append([]string(nil), valid...), "--gvisor-profile", "/run/profile")},
		{name: "gvisor and host process cgroup are mutually exclusive", arguments: append(replaceFlag("--backend", "gvisor"), "--gvisor-profile", "/run/profile", "--process-cgroup-root", "/sys/fs/cgroup/test")},
		{name: "unsupported backend", arguments: replaceFlag("--backend", "mock")},
		{name: "missing execution environment", arguments: withoutFlag("--execution-environment-digest")},
		{name: "malformed execution environment", arguments: replaceFlag("--execution-environment-digest", "sha256:aa")},
		{name: "unsupported protocol", arguments: replaceFlag("--protocol-version", "2")},
		{name: "missing command manifest owner", arguments: withoutFlag("--command-manifest-owner-uid")},
		{name: "zero command manifest owner", arguments: replaceFlag("--command-manifest-owner-uid", "0")},
		{name: "noncanonical command manifest owner", arguments: replaceFlag("--command-manifest-owner-uid", "065534")},
		{name: "command manifest owner sentinel", arguments: replaceFlag("--command-manifest-owner-uid", "4294967295")},
		{name: "no allowed client", arguments: withoutFlag("--allow-client-uid")},
		{name: "noncanonical UID", arguments: replaceFlag("--allow-client-uid", "065534")},
		{name: "relative socket", arguments: replaceFlag("--control-socket", "control.sock")},
		{name: "duplicate UID", arguments: append(append([]string(nil), valid...), "--allow-client-uid", "65534")},
		{name: "duplicate socket", arguments: append(append([]string(nil), valid...), "--control-socket", "/tmp/other.sock")},
		{name: "extra argument", arguments: append(append([]string(nil), valid...), "extra")},
		{name: "relative process cgroup root", arguments: append(append([]string(nil), valid...), "--process-cgroup-root", "sys/fs/cgroup/sandbox")},
		{name: "noncanonical process cgroup root", arguments: append(append([]string(nil), valid...), "--process-cgroup-root", "/sys/fs/cgroup/../sandbox")},
		{name: "empty process cgroup root", arguments: append(append([]string(nil), valid...), "--process-cgroup-root", "")},
		{name: "duplicate process cgroup root", arguments: append(append([]string(nil), valid...), "--process-cgroup-root", "/sys/fs/cgroup/a", "--process-cgroup-root", "/sys/fs/cgroup/b")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			read := false
			exitCode := execute(context.Background(), test.arguments, daemonDependencies{
				stderr: io.Discard,
				readNonce: func(context.Context) ([]byte, error) {
					read = true
					return nil, errors.New("must not be called")
				},
				loadCommands: func(string, uint32) (map[string]string, error) {
					t.Fatal("invalid arguments reached command manifest loading")
					return nil, nil
				},
			})
			if exitCode != 2 || read {
				t.Fatalf("execute() = %d, nonce read = %t", exitCode, read)
			}
		})
	}
}

func TestExecuteUsesPerProcessCgroupRunnerOrFailsClosed(t *testing.T) {
	t.Parallel()

	arguments := []string{
		"--control-socket", "/run/circulusd/control/control.sock",
		"--sandbox-id", testSandboxID,
		"--generation", "7",
		"--backend", "nsjail",
		"--execution-environment-digest", testExecutionEnvironmentDigest,
		"--protocol-version", "1",
		"--command-manifest-owner-uid", "65534",
		"--allow-client-uid", "65534",
		"--process-cgroup-root", "/sys/fs/cgroup/sandbox",
	}
	base := func(t *testing.T) daemonDependencies {
		return daemonDependencies{
			stderr: io.Discard,
			loadCommands: func(string, uint32) (map[string]string, error) {
				return map[string]string{"echo": "/usr/bin/echo"}, nil
			},
			readNonce: func(context.Context) ([]byte, error) {
				return bytes.Repeat([]byte{0x5a}, launchNonceBytes), nil
			},
			newSupervisor: sandboxd.NewSupervisor,
			listen: func(sandboxrpc.ServerConfig) (daemonServer, error) {
				return &recordingServer{}, nil
			},
			runner: sandboxd.NewFakeRunner(),
		}
	}
	t.Run("delegated root", func(t *testing.T) {
		t.Parallel()
		cgroupRunner := sandboxd.NewFakeRunner()
		var supervisorConfig sandboxd.Config
		dependencies := base(t)
		dependencies.newCgroupRunner = func(root string) (sandboxd.Runner, error) {
			if root != "/sys/fs/cgroup/sandbox" {
				t.Fatalf("process cgroup root = %q", root)
			}
			return cgroupRunner, nil
		}
		dependencies.newSupervisor = func(config sandboxd.Config) (*sandboxd.Supervisor, error) {
			supervisorConfig = config
			return sandboxd.NewSupervisor(config)
		}
		if exitCode := execute(context.Background(), arguments, dependencies); exitCode != 0 {
			t.Fatalf("execute() = %d, want 0", exitCode)
		}
		if supervisorConfig.Runner != cgroupRunner {
			t.Fatalf("supervisor runner = %#v, want the per-process cgroup runner", supervisorConfig.Runner)
		}
	})
	t.Run("unavailable root", func(t *testing.T) {
		t.Parallel()
		var stderr bytes.Buffer
		dependencies := base(t)
		dependencies.stderr = &stderr
		dependencies.newCgroupRunner = func(string) (sandboxd.Runner, error) {
			return nil, fmt.Errorf("%w: /sys/fs/cgroup/sandbox is not a cgroup v2 directory", sandboxd.ErrProcessCgroupUnavailable)
		}
		dependencies.readNonce = func(context.Context) ([]byte, error) {
			t.Fatal("unavailable cgroup containment reached launch capability reading")
			return nil, nil
		}
		if exitCode := execute(context.Background(), arguments, dependencies); exitCode != 1 {
			t.Fatalf("execute() = %d, want 1", exitCode)
		}
		if !strings.Contains(stderr.String(), "not a cgroup v2 directory") {
			t.Fatalf("stderr = %q, want the containment failure", stderr.String())
		}
	})
	t.Run("missing adapter", func(t *testing.T) {
		t.Parallel()
		if exitCode := execute(context.Background(), arguments, base(t)); exitCode != 1 {
			t.Fatalf("execute() = %d, want 1", exitCode)
		}
	})
}

func TestExecuteFailsClosedAndClearsNonceOnStartupErrors(t *testing.T) {
	t.Parallel()

	arguments := []string{
		"--control-socket", "/run/circulusd/control/control.sock",
		"--sandbox-id", testSandboxID,
		"--generation", "7",
		"--backend", "nsjail",
		"--execution-environment-digest", testExecutionEnvironmentDigest,
		"--protocol-version", "1",
		"--command-manifest-owner-uid", "65534",
		"--allow-client-uid", "65534",
	}
	t.Run("pre-canceled context", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		read := false
		exitCode := execute(ctx, arguments, daemonDependencies{
			stderr: io.Discard,
			loadCommands: func(string, uint32) (map[string]string, error) {
				t.Fatal("pre-canceled daemon loaded the command manifest")
				return nil, nil
			},
			readNonce: func(context.Context) ([]byte, error) {
				read = true
				return nil, nil
			},
			newSupervisor: sandboxd.NewSupervisor,
			listen: func(sandboxrpc.ServerConfig) (daemonServer, error) {
				return nil, errors.New("must not listen")
			},
			runner: sandboxd.NewFakeRunner(),
		})
		if exitCode != 1 || read {
			t.Fatalf("execute(pre-canceled) = %d, nonce read = %t", exitCode, read)
		}
	})
	t.Run("nonce read", func(t *testing.T) {
		t.Parallel()
		exitCode := execute(context.Background(), arguments, daemonDependencies{
			stderr: io.Discard,
			loadCommands: func(string, uint32) (map[string]string, error) {
				return map[string]string{"echo": "/usr/bin/echo"}, nil
			},
			readNonce: func(context.Context) ([]byte, error) { return nil, errors.New("read failed") },
		})
		if exitCode != 1 {
			t.Fatalf("execute() = %d, want 1", exitCode)
		}
	})

	t.Run("listen", func(t *testing.T) {
		t.Parallel()
		nonce := bytes.Repeat([]byte{0xa5}, launchNonceBytes)
		var passedNonce []byte
		exitCode := execute(context.Background(), arguments, daemonDependencies{
			stderr: io.Discard,
			loadCommands: func(string, uint32) (map[string]string, error) {
				return map[string]string{"echo": "/usr/bin/echo"}, nil
			},
			readNonce:     func(context.Context) ([]byte, error) { return nonce, nil },
			newSupervisor: sandboxd.NewSupervisor,
			listen: func(config sandboxrpc.ServerConfig) (daemonServer, error) {
				passedNonce = config.OneTimeNonce
				return nil, errors.New("listen failed")
			},
			runner: sandboxd.NewFakeRunner(),
		})
		if exitCode != 1 || !allZero(nonce) || !allZero(passedNonce) {
			t.Fatalf("execute() = %d, nonce = %x, passed = %x", exitCode, nonce, passedNonce)
		}
	})

	t.Run("server cleanup", func(t *testing.T) {
		t.Parallel()
		var stderr bytes.Buffer
		server := &recordingServer{closeErr: errors.New("secret cleanup detail")}
		exitCode := execute(context.Background(), arguments, daemonDependencies{
			stderr: &stderr,
			loadCommands: func(string, uint32) (map[string]string, error) {
				return map[string]string{"echo": "/usr/bin/echo"}, nil
			},
			readNonce:     func(context.Context) ([]byte, error) { return bytes.Repeat([]byte{0x5a}, launchNonceBytes), nil },
			newSupervisor: sandboxd.NewSupervisor,
			listen: func(sandboxrpc.ServerConfig) (daemonServer, error) {
				return server, nil
			},
			runner: sandboxd.NewFakeRunner(),
		})
		if exitCode != 1 || server.closes != 1 || !strings.Contains(stderr.String(), "close control socket") ||
			strings.Contains(stderr.String(), "secret cleanup detail") {
			t.Fatalf("execute()=%d closes=%d stderr=%q", exitCode, server.closes, stderr.String())
		}
	})
}

func TestExecuteFailsClosedOnIncompleteDependencyAdapters(t *testing.T) {
	t.Parallel()

	if exitCode := execute(context.Background(), []string{"--unknown"}, daemonDependencies{}); exitCode != 2 {
		t.Fatalf("execute(unknown flag, nil stderr) = %d, want 2", exitCode)
	}
	arguments := []string{
		"--control-socket", "/run/circulusd/control/control.sock",
		"--sandbox-id", testSandboxID,
		"--generation", "7",
		"--backend", "nsjail",
		"--execution-environment-digest", testExecutionEnvironmentDigest,
		"--protocol-version", "1",
		"--command-manifest-owner-uid", "65534",
		"--allow-client-uid", "65534",
	}
	base := daemonDependencies{
		stderr: io.Discard,
		loadCommands: func(string, uint32) (map[string]string, error) {
			return map[string]string{"echo": "/usr/bin/echo"}, nil
		},
		readNonce: func(context.Context) ([]byte, error) {
			return bytes.Repeat([]byte{0x5a}, launchNonceBytes), nil
		},
		runner: sandboxd.NewFakeRunner(),
	}
	t.Run("nil supervisor", func(t *testing.T) {
		dependencies := base
		dependencies.newSupervisor = func(sandboxd.Config) (*sandboxd.Supervisor, error) {
			return nil, nil
		}
		dependencies.listen = func(sandboxrpc.ServerConfig) (daemonServer, error) {
			t.Fatal("nil supervisor reached listener construction")
			return nil, nil
		}
		if exitCode := execute(context.Background(), arguments, dependencies); exitCode != 1 {
			t.Fatalf("execute(nil supervisor) = %d, want 1", exitCode)
		}
	})
	t.Run("nil server", func(t *testing.T) {
		dependencies := base
		dependencies.newSupervisor = sandboxd.NewSupervisor
		dependencies.listen = func(sandboxrpc.ServerConfig) (daemonServer, error) {
			return nil, nil
		}
		if exitCode := execute(context.Background(), arguments, dependencies); exitCode != 1 {
			t.Fatalf("execute(nil server) = %d, want 1", exitCode)
		}
	})
}

func TestReadLaunchNonceFDRequiresExactAnonymousPipe(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		payload []byte
		wantErr bool
	}{
		{name: "exact", payload: bytes.Repeat([]byte{0x5a}, launchNonceBytes)},
		{name: "short", payload: bytes.Repeat([]byte{0x5a}, launchNonceBytes-1), wantErr: true},
		{name: "trailing byte", payload: bytes.Repeat([]byte{0x5a}, launchNonceBytes+1), wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			duplicate, err := unix.Dup(int(read.Fd()))
			if err != nil {
				t.Fatal(err)
			}
			if err := read.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := write.Write(test.payload); err != nil {
				t.Fatal(err)
			}
			if err := write.Close(); err != nil {
				t.Fatal(err)
			}
			nonce, err := readLaunchNonceFD(context.Background(), duplicate, time.Second)
			if test.wantErr {
				if err == nil || nonce != nil {
					t.Fatalf("readLaunchNonceFD() = %x, %v", nonce, err)
				}
				return
			}
			if err != nil || !bytes.Equal(nonce, test.payload) {
				t.Fatalf("readLaunchNonceFD() = %x, %v", nonce, err)
			}
		})
	}

	path := filepath.Join(t.TempDir(), "nonce")
	if err := os.WriteFile(path, bytes.Repeat([]byte{0x5a}, launchNonceBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	duplicate, err := unix.Dup(int(file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if nonce, err := readLaunchNonceFD(context.Background(), duplicate, time.Second); err == nil || nonce != nil {
		t.Fatalf("readLaunchNonceFD(regular) = %x, %v", nonce, err)
	}
}

func TestReadLaunchNonceFDBoundsAnOpenPipe(t *testing.T) {
	t.Parallel()

	openPipe := func(t *testing.T, payload []byte) int {
		t.Helper()
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = write.Close() })
		duplicate, err := unix.Dup(int(read.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		if err := read.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := write.Write(payload); err != nil {
			t.Fatal(err)
		}
		return duplicate
	}
	type readOutcome struct {
		nonce []byte
		err   error
	}
	readAsync := func(ctx context.Context, fileDescriptor int, eofTimeout time.Duration) <-chan readOutcome {
		outcome := make(chan readOutcome, 1)
		go func() {
			nonce, err := readLaunchNonceFD(ctx, fileDescriptor, eofTimeout)
			outcome <- readOutcome{nonce: nonce, err: err}
		}()
		return outcome
	}
	expectRejected := func(t *testing.T, outcome <-chan readOutcome) {
		t.Helper()
		select {
		case got := <-outcome:
			if got.err == nil || got.nonce != nil {
				t.Fatalf("readLaunchNonceFD() = %x, %v, want rejection", got.nonce, got.err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("readLaunchNonceFD() kept waiting on a pipe that was never closed")
		}
	}

	t.Run("nonce without EOF", func(t *testing.T) {
		t.Parallel()
		descriptor := openPipe(t, bytes.Repeat([]byte{0x5a}, launchNonceBytes))
		expectRejected(t, readAsync(context.Background(), descriptor, 50*time.Millisecond))
	})
	t.Run("extra bytes without EOF", func(t *testing.T) {
		t.Parallel()
		descriptor := openPipe(t, bytes.Repeat([]byte{0x5a}, 2*launchNonceBytes))
		expectRejected(t, readAsync(context.Background(), descriptor, time.Hour))
	})
	t.Run("cancelled before the nonce", func(t *testing.T) {
		t.Parallel()
		descriptor := openPipe(t, nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		outcome := readAsync(ctx, descriptor, time.Hour)
		time.Sleep(50 * time.Millisecond)
		cancel()
		expectRejected(t, outcome)
	})
	t.Run("cancelled before EOF", func(t *testing.T) {
		t.Parallel()
		descriptor := openPipe(t, bytes.Repeat([]byte{0x5a}, launchNonceBytes))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		outcome := readAsync(ctx, descriptor, time.Hour)
		time.Sleep(50 * time.Millisecond)
		cancel()
		expectRejected(t, outcome)
	})
}

type recordingServer struct {
	serves   int
	closes   int
	closeErr error
}

func (server *recordingServer) Serve(context.Context) error {
	server.serves++
	return nil
}

func (server *recordingServer) Close() error {
	server.closes++
	return server.closeErr
}

func allZero(value []byte) bool {
	for _, item := range value {
		if item != 0 {
			return false
		}
	}
	return true
}
