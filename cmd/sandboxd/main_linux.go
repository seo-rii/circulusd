//go:build linux

// sandboxd is the process supervisor that runs inside a sandbox. It reads a
// 32-byte one-time launch nonce from file descriptor 3, which must be a pipe,
// loads the sealed command manifest, and serves the sandbox process protocol
// (package sandboxrpc) on a private Unix socket. Its process runner uses
// os/exec and relies on the surrounding NsJail, Docker or Firecracker sandbox
// for isolation. sandboxd reaps every orphaned descendant of its tools, and
// with --process-cgroup-root it gives each tool process its own cgroup v2
// kill domain; it fails to start rather than run without one it was given.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/executor/gvisor"
	"github.com/hancomac/circulusd/internal/executor/kata"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sandboxd"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
	"golang.org/x/sys/unix"
)

const (
	defaultControlSocketPath = "/run/circulusd/control/control.sock"
	defaultCommandManifest   = "/etc/circulusd/commands.json"
	workspaceRoot            = "/workspace"
	launchNonceFD            = 3
	launchNonceBytes         = 32
	launchNonceEOFTimeout    = 5 * time.Second
	maximumAllowedClientUIDs = 64
	maximumSharedGeneration  = uint64(9_007_199_254_740_991)
	defaultReplayLimitBytes  = 1 << 20
	defaultReplayLimitEvents = 4096
	defaultSubscriberBuffer  = 64
	defaultProcessReadBytes  = 32 << 10
	supportedProtocolVersion = "1"
)

type daemonServer interface {
	Serve(context.Context) error
	Close() error
}

type daemonDependencies struct {
	stderr        io.Writer
	readNonce     func(context.Context) ([]byte, error)
	loadCommands  func(string, uint32) (map[string]string, error)
	newSupervisor func(sandboxd.Config) (*sandboxd.Supervisor, error)
	listen        func(sandboxrpc.ServerConfig) (daemonServer, error)
	runner        sandboxd.Runner
	// newCgroupRunner builds the runner used with --process-cgroup-root.
	newCgroupRunner func(string) (sandboxd.Runner, error)
	// isDirectory reports whether a path in the sandbox is a directory. Nil
	// selects the file system.
	isDirectory func(string) bool
}

type singleStringValue struct {
	name  string
	value string
	set   bool
}

func (value *singleStringValue) String() string {
	if value == nil {
		return ""
	}
	return value.value
}

func (value *singleStringValue) Set(raw string) error {
	if value.set {
		return fmt.Errorf("%s may only be supplied once", value.name)
	}
	value.value = raw
	value.set = true
	return nil
}

type uidValues struct {
	values []uint32
}

func (values *uidValues) String() string {
	if values == nil || len(values.values) == 0 {
		return ""
	}
	encoded := make([]string, len(values.values))
	for index, value := range values.values {
		encoded[index] = strconv.FormatUint(uint64(value), 10)
	}
	return strings.Join(encoded, ",")
}

func (values *uidValues) Set(raw string) error {
	parsed, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || strconv.FormatUint(parsed, 10) != raw {
		return fmt.Errorf("UID must be a canonical unsigned 32-bit integer")
	}
	if len(values.values) >= maximumAllowedClientUIDs {
		return fmt.Errorf("at most %d client UIDs may be allowed", maximumAllowedClientUIDs)
	}
	uid := uint32(parsed)
	for _, existing := range values.values {
		if existing == uid {
			return fmt.Errorf("client UID %d is repeated", uid)
		}
	}
	values.values = append(values.values, uid)
	return nil
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--unkernel-import" || os.Args[1] == "--unkernel-export") {
		if err := transferUnkernelWorkspace(os.Args[1]); err != nil {
			fmt.Fprintln(os.Stderr, "sandboxd: guest workspace transfer failed:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--unkernel-relay" {
		if err := relayUnkernelControl(); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) >= 3 && os.Args[1] == "--unkernel-tool" {
		if err := execUnkernelTool(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "sandboxd: cannot start unprivileged guest tool")
			os.Exit(126)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// sandboxd is PID 1 of its sandbox, or a subreaper otherwise: every
	// orphaned tool descendant becomes its child and must be reaped.
	stopReaper, err := sandboxd.StartOrphanReaper()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sandboxd: start orphan reaper: %v\n", err)
		os.Exit(1)
	}
	exitCode := execute(ctx, os.Args[1:], defaultDependencies())
	stopReaper()
	os.Exit(exitCode)
}

func execute(ctx context.Context, arguments []string, dependencies daemonDependencies) (exitCode int) {
	flags := flag.NewFlagSet("sandboxd", flag.ContinueOnError)
	flagOutput := dependencies.stderr
	if flagOutput == nil {
		flagOutput = io.Discard
	}
	flags.SetOutput(flagOutput)
	socketPath := singleStringValue{name: "control socket", value: defaultControlSocketPath}
	manifestPath := singleStringValue{name: "command manifest", value: defaultCommandManifest}
	manifestOwnerUID := singleStringValue{name: "command manifest owner UID"}
	sandboxID := singleStringValue{name: "sandbox ID"}
	generationValue := singleStringValue{name: "generation"}
	gvisorProfile := singleStringValue{name: "gvisor profile"}
	backendValue := singleStringValue{name: "backend"}
	executionEnvironmentDigestValue := singleStringValue{name: "execution environment digest"}
	protocolVersion := singleStringValue{name: "protocol version"}
	processCgroupRoot := singleStringValue{name: "process cgroup root"}
	var allowedClientUIDs uidValues
	flags.Var(&socketPath, "control-socket", "canonical absolute private control socket path")
	flags.Var(&manifestPath, "command-manifest", "canonical absolute sealed command manifest path")
	flags.Var(&manifestOwnerUID, "command-manifest-owner-uid", "expected owner UID of the sealed command manifest")
	flags.Var(&sandboxID, "sandbox-id", "launch-time sandbox identity")
	flags.Var(&generationValue, "generation", "positive launch-time sandbox generation")
	flags.Var(&backendValue, "backend", "launch-time execution backend: nsjail, docker, firecracker, unkernel, gvisor, or kata")
	flags.Var(&gvisorProfile, "gvisor-profile", "private per-generation rootless runsc launch profile")
	flags.Var(&executionEnvironmentDigestValue, "execution-environment-digest", "canonical launch-time SHA-256 environment digest")
	flags.Var(&protocolVersion, "protocol-version", "sandbox protocol major version")
	flags.Var(&allowedClientUIDs, "allow-client-uid", "peer UID allowed to use the private socket; may be repeated")
	flags.Var(&processCgroupRoot, "process-cgroup-root", "canonical absolute delegated cgroup v2 directory; each tool process gets its own child cgroup")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		return 2
	}
	parsedSandboxID, sandboxIDError := identity.Parse(identity.Sandbox, sandboxID.value)
	generation, generationError := strconv.ParseUint(generationValue.value, 10, 64)
	parsedManifestOwnerUID, manifestOwnerError := strconv.ParseUint(manifestOwnerUID.value, 10, 32)
	backend := v1.ExecutionBackend_EXECUTION_BACKEND_UNSPECIFIED
	switch backendValue.value {
	case "nsjail":
		backend = v1.ExecutionBackend_EXECUTION_BACKEND_NSJAIL
	case "docker":
		backend = v1.ExecutionBackend_EXECUTION_BACKEND_DOCKER
	case "gvisor":
		backend = v1.ExecutionBackend_EXECUTION_BACKEND_GVISOR
	case "kata":
		backend = v1.ExecutionBackend_EXECUTION_BACKEND_KATA
	case "firecracker":
		backend = v1.ExecutionBackend_EXECUTION_BACKEND_FIRECRACKER
	case "unkernel":
		backend = v1.ExecutionBackend_EXECUTION_BACKEND_UNKERNEL
	}
	executionEnvironmentDigest, executionEnvironmentDigestError := hex.DecodeString(
		strings.TrimPrefix(executionEnvironmentDigestValue.value, "sha256:"),
	)
	validExecutionEnvironmentDigest := executionEnvironmentDigestValue.set &&
		len(executionEnvironmentDigestValue.value) == len("sha256:")+sha256.Size*2 &&
		strings.HasPrefix(executionEnvironmentDigestValue.value, "sha256:") &&
		executionEnvironmentDigestValue.value == strings.ToLower(executionEnvironmentDigestValue.value) &&
		executionEnvironmentDigestError == nil && len(executionEnvironmentDigest) == sha256.Size
	if sandboxIDError != nil || generationError != nil || generation == 0 ||
		generation > maximumSharedGeneration || strconv.FormatUint(generation, 10) != generationValue.value ||
		backend == v1.ExecutionBackend_EXECUTION_BACKEND_UNSPECIFIED || !backendValue.set ||
		!validExecutionEnvironmentDigest || (gvisorProfile.set != (backend == v1.ExecutionBackend_EXECUTION_BACKEND_GVISOR)) ||
		(gvisorProfile.set && (processCgroupRoot.set || !filepath.IsAbs(gvisorProfile.value) || filepath.Clean(gvisorProfile.value) != gvisorProfile.value)) ||
		manifestOwnerError != nil || parsedManifestOwnerUID == 0 || parsedManifestOwnerUID == uint64(^uint32(0)) ||
		strconv.FormatUint(parsedManifestOwnerUID, 10) != manifestOwnerUID.value || !manifestOwnerUID.set ||
		protocolVersion.value != supportedProtocolVersion || !protocolVersion.set ||
		len(allowedClientUIDs.values) == 0 || socketPath.value == "" || len(socketPath.value) > 107 ||
		!filepath.IsAbs(socketPath.value) || filepath.Clean(socketPath.value) != socketPath.value ||
		socketPath.value == string(filepath.Separator) || manifestPath.value == "" ||
		!filepath.IsAbs(manifestPath.value) || filepath.Clean(manifestPath.value) != manifestPath.value ||
		manifestPath.value == string(filepath.Separator) ||
		(processCgroupRoot.set && (!filepath.IsAbs(processCgroupRoot.value) ||
			filepath.Clean(processCgroupRoot.value) != processCgroupRoot.value ||
			processCgroupRoot.value == string(filepath.Separator))) {
		if dependencies.stderr != nil {
			fmt.Fprintln(dependencies.stderr, "sandboxd: invalid launch authority or path")
		}
		return 2
	}
	if ctx == nil || dependencies.stderr == nil || dependencies.readNonce == nil ||
		dependencies.loadCommands == nil || dependencies.newSupervisor == nil ||
		dependencies.listen == nil || dependencies.runner == nil {
		return 1
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintln(dependencies.stderr, "sandboxd: launch context is unavailable")
		return 1
	}
	runner := dependencies.runner
	if processCgroupRoot.set {
		if dependencies.newCgroupRunner == nil {
			return 1
		}
		cgroupRunner, err := dependencies.newCgroupRunner(processCgroupRoot.value)
		if err != nil || cgroupRunner == nil {
			fmt.Fprintf(dependencies.stderr, "sandboxd: per-process cgroup containment: %v\n", err)
			return 1
		}
		runner = cgroupRunner
	}

	if backend == v1.ExecutionBackend_EXECUTION_BACKEND_UNKERNEL {
		if os.Geteuid() != 0 || parsedManifestOwnerUID == unkernelToolUID ||
			len(allowedClientUIDs.values) != 1 || allowedClientUIDs.values[0] != 0 {
			fmt.Fprintln(dependencies.stderr, "sandboxd: invalid unkernel guest credentials")
			return 1
		}
		runner = unkernelToolRunner{runner}
	}
	if backend == v1.ExecutionBackend_EXECUTION_BACKEND_KATA {
		if os.Getpid() != 1 || os.Geteuid() != 0 || parsedManifestOwnerUID != 1001 || len(allowedClientUIDs.values) != 1 || allowedClientUIDs.values[0] != 0 {
			fmt.Fprintln(dependencies.stderr, "sandboxd: invalid Kata control or manifest credentials")
			return 1
		}
	}

	commands, err := dependencies.loadCommands(manifestPath.value, uint32(parsedManifestOwnerUID))
	if err != nil {
		fmt.Fprintf(dependencies.stderr, "sandboxd: load command manifest: %v\n", err)
		return 1
	}
	var workspaceScope sandboxrpc.WorkspaceScope
	var workspaceDeadlineUnixMS int64
	var stopGeneration context.CancelFunc
	if backend == v1.ExecutionBackend_EXECUTION_BACKEND_KATA {
		grant, err := readKataWorkspaceGrant(kata.GuestWorkspaceBindingPath)
		if err != nil {
			fmt.Fprintf(dependencies.stderr, "sandboxd: load Kata workspace binding: %v\n", err)
			return 1
		}
		workspaceScope, workspaceDeadlineUnixMS = grant.Scope, grant.DeadlineUnixMS
		ctx, stopGeneration = context.WithDeadline(ctx, time.UnixMilli(workspaceDeadlineUnixMS))
		defer stopGeneration()
		runner = kataRunner{runner, stopGeneration}
	}
	if gvisorProfile.set {
		config, err := gvisor.LoadConfig(gvisorProfile.value)
		if err == nil {
			err = config.ValidateControlPaths(gvisorProfile.value, socketPath.value, manifestPath.value)
		}
		if err != nil {
			fmt.Fprintf(dependencies.stderr, "sandboxd: gvisor profile: %v\n", err)
			return 1
		}
		runsc, err := gvisor.NewRunner(ctx, config, commands, sandboxd.LaunchAuthority{SandboxID: parsedSandboxID.String(), Generation: generation}, executionEnvironmentDigestValue.value)
		if err != nil {
			fmt.Fprintf(dependencies.stderr, "sandboxd: initialize gvisor: %v\n", err)
			return 1
		}
		defer func() {
			if err := runsc.Close(); err != nil {
				fmt.Fprintf(dependencies.stderr, "sandboxd: close gvisor: %v\n", err)
				exitCode = 1
			}
		}()
		runner = runsc
		workspaceScope = config.Binding
	}
	nonce, err := dependencies.readNonce(ctx)
	if err != nil || len(nonce) != launchNonceBytes {
		clearBytes(nonce)
		fmt.Fprintln(dependencies.stderr, "sandboxd: read launch capability")
		return 1
	}

	supervisor, err := dependencies.newSupervisor(sandboxd.Config{
		Authority: sandboxd.LaunchAuthority{
			SandboxID:  parsedSandboxID.String(),
			Generation: generation,
		},
		WorkspaceRoot:     workspaceRoot,
		Commands:          commands,
		ToolEnvironment:   toolEnvironmentOverrides(workspaceRoot, dependencies.isDirectory),
		Runner:            runner,
		ReplayLimitBytes:  defaultReplayLimitBytes,
		ReplayLimitEvents: defaultReplayLimitEvents,
		SubscriberBuffer:  defaultSubscriberBuffer,
		ReadChunkBytes:    defaultProcessReadBytes,
	})
	if err != nil || supervisor == nil {
		clearBytes(nonce)
		fmt.Fprintln(dependencies.stderr, "sandboxd: initialize supervisor")
		return 1
	}
	defer supervisor.Fence(generation + 1) // generation is bounded below uint64 overflow.

	server, err := dependencies.listen(sandboxrpc.ServerConfig{
		WorkspaceScope:             workspaceScope,
		WorkspaceDeadlineUnixMS:    workspaceDeadlineUnixMS,
		StopGeneration:             stopGeneration,
		SocketPath:                 socketPath.value,
		AllowedClientUIDs:          append([]uint32(nil), allowedClientUIDs.values...),
		SandboxID:                  []byte(parsedSandboxID.String()),
		SandboxGeneration:          generation,
		Backend:                    backend,
		ExecutionEnvironmentDigest: append([]byte(nil), executionEnvironmentDigest...),
		OneTimeNonce:               nonce,
		Supervisor:                 supervisor,
	})
	clearBytes(nonce)
	if err != nil || server == nil {
		fmt.Fprintf(dependencies.stderr, "sandboxd: listen on control socket: %v\n", err)
		return 1
	}
	serveError := server.Serve(ctx)
	closeError := server.Close()
	if serveError != nil {
		fmt.Fprintf(dependencies.stderr, "sandboxd: serve control socket: %v\n", serveError)
		return 1
	}
	if closeError != nil {
		fmt.Fprintln(dependencies.stderr, "sandboxd: close control socket")
		return 1
	}
	return 0
}

// toolEnvironmentOverrides adapts the fixed tool base environment to the
// sandbox this supervisor was launched in. The base names the NsJail plan's
// /scratch tmpfs as HOME; a launcher that mounts no such directory would
// leave every tool with a HOME that does not exist, so those tools get the
// workspace root, which always exists and is theirs to write.
func toolEnvironmentOverrides(workspace string, isDirectory func(string) bool) []string {
	if isDirectory == nil {
		isDirectory = func(path string) bool {
			information, err := os.Stat(path)
			return err == nil && information.IsDir()
		}
	}
	for _, entry := range sandboxd.ToolBaseEnvironment() {
		if home, found := strings.CutPrefix(entry, "HOME="); found && !isDirectory(home) {
			return []string{"HOME=" + workspace}
		}
	}
	return nil
}

func defaultDependencies() daemonDependencies {
	return daemonDependencies{
		stderr: os.Stderr,
		readNonce: func(ctx context.Context) ([]byte, error) {
			return readLaunchNonceFD(ctx, launchNonceFD, launchNonceEOFTimeout)
		},
		loadCommands:  sandboxd.LoadCommandManifest,
		newSupervisor: sandboxd.NewSupervisor,
		listen: func(config sandboxrpc.ServerConfig) (daemonServer, error) {
			return sandboxrpc.ListenServer(config)
		},
		runner:          sandboxd.NewDevelopmentExecRunner(),
		newCgroupRunner: sandboxd.NewCgroupExecRunner,
	}
}

func readLaunchNonceFD(ctx context.Context, fileDescriptor int, eofTimeout time.Duration) ([]byte, error) {
	if fileDescriptor < 0 {
		return nil, errors.New("sandboxd: invalid launch capability descriptor")
	}
	// A non-blocking descriptor is pollable, so read deadlines and launch
	// cancellation can interrupt a launcher that never writes or closes it.
	if err := unix.SetNonblock(fileDescriptor, true); err != nil {
		_ = unix.Close(fileDescriptor)
		return nil, errors.New("sandboxd: launch capability descriptor is unavailable")
	}
	file := os.NewFile(uintptr(fileDescriptor), "sandboxd-launch-capability")
	if file == nil {
		return nil, errors.New("sandboxd: launch capability descriptor is unavailable")
	}
	defer file.Close()
	information, err := file.Stat()
	if err != nil || information.Mode().Type() != os.ModeNamedPipe {
		return nil, errors.New("sandboxd: launch capability must be supplied through a pipe")
	}
	stop := context.AfterFunc(ctx, func() { _ = file.SetReadDeadline(time.Now()) })
	defer stop()
	nonce := make([]byte, launchNonceBytes)
	if _, err := io.ReadFull(file, nonce); err != nil {
		clearBytes(nonce)
		return nil, errors.New("sandboxd: launch capability has an invalid length")
	}
	// The nonce must be the whole pipe content. Set the EOF bound before
	// checking cancellation so a later cancellation still overrides it.
	if err := file.SetReadDeadline(time.Now().Add(eofTimeout)); err != nil || ctx.Err() != nil {
		clearBytes(nonce)
		return nil, errors.New("sandboxd: launch capability was not closed")
	}
	var trailing [1]byte
	if count, err := file.Read(trailing[:]); count != 0 || !errors.Is(err, io.EOF) {
		clearBytes(nonce)
		return nil, errors.New("sandboxd: launch capability has an invalid length or was not closed")
	}
	return nonce, nil
}

func clearBytes(value []byte) {
	clear(value)
}
