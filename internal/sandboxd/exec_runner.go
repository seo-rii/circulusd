package sandboxd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
)

// toolBaseEnvironment is the fixed environment every tool process starts
// with. It matches the variables the NsJail launch plan gives sandboxd
// (PATH, HOME on the per-sandbox scratch tmpfs, TMPDIR) plus a UTF-8 locale
// that needs no generated locale data. Entries are sorted by name.
var toolBaseEnvironment = []string{
	"HOME=/scratch",
	"LANG=C.UTF-8",
	"PATH=/usr/local/bin:/usr/bin:/bin",
	"TMPDIR=/tmp",
}

// ToolBaseEnvironment returns a copy of the fixed base environment given to
// every tool process before RunSpec.Environment overrides are applied.
func ToolBaseEnvironment() []string {
	return append([]string(nil), toolBaseEnvironment...)
}

// toolEnvironment applies trusted overrides to the base environment. It never
// consults the supervisor's own environment.
func toolEnvironment(overrides []string) ([]string, error) {
	environment := ToolBaseEnvironment()
	seen := make(map[string]struct{}, len(overrides))
	for _, entry := range overrides {
		name, _, found := strings.Cut(entry, "=")
		if !found || name == "" || strings.IndexByte(entry, 0) >= 0 {
			return nil, fmt.Errorf("%w: tool environment entries must be NAME=value without NUL", ErrInvalidRequest)
		}
		if _, repeated := seen[name]; repeated {
			return nil, fmt.Errorf("%w: tool environment name %q is repeated", ErrInvalidRequest, name)
		}
		seen[name] = struct{}{}
		replaced := false
		for index, base := range environment {
			if strings.HasPrefix(base, name+"=") {
				environment[index] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			environment = append(environment, entry)
		}
	}
	return environment, nil
}

// processContainer is a kill domain holding one process and all of its
// descendants, whatever process group or session they move to.
type processContainer interface {
	// configure arranges for the process to start inside the container.
	configure(*syscall.SysProcAttr)
	// kill ends every process in the container.
	kill() error
	// release kills any remaining process and removes the container.
	release()
}

// NewDevelopmentExecRunner returns the local os/exec implementation. It is a
// development adapter, not a replacement for NsJail, Docker, or Firecracker.
// Its kill domain is the process group, which descendants leave with setsid;
// NewCgroupExecRunner gives each process its own cgroup instead.
func NewDevelopmentExecRunner() Runner {
	return developmentExecRunner{}
}

type developmentExecRunner struct {
	// newContainer, when set, gives each process its own kill domain.
	newContainer func() (processContainer, error)
}

// ProcessContainment reports the kill domain of this runner's processes.
func (runner developmentExecRunner) ProcessContainment() ProcessContainment {
	if runner.newContainer != nil {
		return ProcessContainmentCgroup
	}
	return ProcessContainmentProcessGroup
}

func (runner developmentExecRunner) Start(ctx context.Context, spec RunSpec) (RunningProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	environment, err := toolEnvironment(spec.Environment)
	if err != nil {
		return nil, err
	}
	command := exec.Command(spec.ExecutablePath, spec.Arguments...)
	command.Dir = spec.WorkingDirectory
	command.Env = environment
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var container processContainer
	if runner.newContainer != nil {
		if container, err = runner.newContainer(); err != nil {
			return nil, err
		}
		container.configure(command.SysProcAttr)
	}
	started := false
	defer func() {
		if !started && container != nil {
			container.release()
		}
	}()
	stdin, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	// StdoutPipe and StderrPipe read ends are closed by Wait as soon as the
	// leader exits, discarding unread output. Own the pipes instead so the
	// supervisor can wait for the leader while it drains them.
	stdout, stdoutWriter, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	stderr, stderrWriter, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stdoutWriter.Close()
		return nil, err
	}
	command.Stdout = stdoutWriter
	command.Stderr = stderrWriter
	pid, err := startManagedChild(func() (int, error) {
		if err := command.Start(); err != nil {
			return 0, err
		}
		return command.Process.Pid, nil
	})
	// The child holds its own copies; the parent's must not delay EOF.
	_ = stdoutWriter.Close()
	_ = stderrWriter.Close()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		return nil, err
	}
	started = true
	return &developmentExecProcess{
		command:   command,
		pid:       pid,
		container: container,
		stdin:     &developmentExecStdin{pipe: stdin},
		stdout:    stdout,
		stderr:    stderr,
	}, nil
}

type developmentExecProcess struct {
	command   *exec.Cmd
	pid       int
	container processContainer
	stdin     *developmentExecStdin
	stdout    io.ReadCloser
	stderr    io.ReadCloser

	releaseOnce sync.Once
}

func (process *developmentExecProcess) Stdin() ProcessStdin {
	return process.stdin
}

type developmentExecStdin struct {
	pipe io.WriteCloser
}

func (stdin *developmentExecStdin) WriteContext(ctx context.Context, data []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	// StdinPipe owns an os.File pipe: closing it interrupts a blocked Write.
	// Join the cancellation callback before returning so it cannot close the
	// pipe after a later caller has begun using it.
	canceled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = stdin.pipe.Close()
		close(canceled)
	})
	written, err := stdin.pipe.Write(data)
	if !stop() {
		<-canceled
	}
	if err != nil && ctx.Err() != nil {
		return written, ctx.Err()
	}
	return written, err
}

func (stdin *developmentExecStdin) Close() error {
	return stdin.pipe.Close()
}

func (process *developmentExecProcess) Stdout() io.ReadCloser {
	return process.stdout
}

func (process *developmentExecProcess) Stderr() io.ReadCloser {
	return process.stderr
}

// SignalGroup delivers interrupt and terminate to the process group. Kill and
// cancel use the process container when there is one, which also reaches
// descendants that left the group.
func (process *developmentExecProcess) SignalGroup(signal ProcessSignal) error {
	var osSignal syscall.Signal
	switch signal {
	case SignalInterrupt:
		osSignal = syscall.SIGINT
	case SignalTerminate:
		osSignal = syscall.SIGTERM
	case SignalKill, SignalCancel:
		if process.container != nil {
			return process.container.kill()
		}
		osSignal = syscall.SIGKILL
	default:
		return ErrInvalidSignal
	}
	err := syscall.Kill(-process.command.Process.Pid, osSignal)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

func (process *developmentExecProcess) Release() {
	process.releaseOnce.Do(func() {
		if process.container != nil {
			process.container.release()
		}
	})
}

func (process *developmentExecProcess) Wait() RunResult {
	err := process.command.Wait()
	releaseManagedChild(process.pid)
	result := RunResult{ExitCode: process.command.ProcessState.ExitCode()}
	if err == nil {
		return result
	}
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) {
		result.Error = err.Error()
		return result
	}
	status, ok := exitError.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() {
		return result
	}
	switch status.Signal() {
	case syscall.SIGINT:
		result.Signal = SignalInterrupt
	case syscall.SIGTERM:
		result.Signal = SignalTerminate
	default:
		result.Signal = SignalKill
	}
	return result
}

var _ Runner = developmentExecRunner{}
var _ RunningProcess = (*developmentExecProcess)(nil)

// managedChildren holds the PIDs of children that a runner waits for itself.
// The orphan reaper never reaps them. A runner starts a child and registers
// it while holding mu, so the reaper cannot see an unregistered child of a
// runner exit.
var managedChildren = struct {
	mu   sync.Mutex
	pids map[int]struct{}
}{pids: make(map[int]struct{})}

func startManagedChild(start func() (int, error)) (int, error) {
	managedChildren.mu.Lock()
	defer managedChildren.mu.Unlock()
	pid, err := start()
	if err != nil {
		return 0, err
	}
	managedChildren.pids[pid] = struct{}{}
	return pid, nil
}

func releaseManagedChild(pid int) {
	managedChildren.mu.Lock()
	delete(managedChildren.pids, pid)
	managedChildren.mu.Unlock()
}
