// Package sandboxd implements the backend-neutral long-lived process
// supervisor core used inside native sandboxes.
package sandboxd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var (
	ErrInvalidConfig      = errors.New("invalid sandbox supervisor config")
	ErrInvalidRequest     = errors.New("invalid process request")
	ErrIDConflict         = errors.New("request or process ID conflict")
	ErrCommandNotAllowed  = errors.New("command is not allowlisted")
	ErrUnknownProcess     = errors.New("unknown process handle")
	ErrStaleGeneration    = errors.New("stale sandbox generation")
	ErrSandboxFenced      = errors.New("sandbox supervisor is fenced")
	ErrStdinClosed        = errors.New("process stdin is closed")
	ErrProcessExited      = errors.New("process has exited")
	ErrReplayUnavailable  = errors.New("requested process event replay is unavailable")
	ErrInvalidCursor      = errors.New("invalid process event cursor")
	ErrOutputBackpressure = errors.New("process event subscriber exceeded its buffer")
	ErrAttachmentLimit    = errors.New("sandbox process attachment capacity exhausted")
	ErrInvalidSignal      = errors.New("invalid process signal")
	ErrInvalidGeneration  = errors.New("generation must increase monotonically")
	// ErrProcessCgroupUnavailable reports that per-process cgroup v2
	// containment was requested but the host cannot provide it. The runner
	// fails closed instead of falling back to process-group signals.
	ErrProcessCgroupUnavailable = errors.New("per-process cgroup v2 containment is unavailable")
)

// ErrProcessExpired reports a handle this supervisor issued whose terminal
// record has since been evicted. It also matches ErrUnknownProcess.
var ErrProcessExpired = fmt.Errorf("%w: terminal process record is no longer retained", ErrUnknownProcess)

// CommandName is a logical environment allowlist key, never a host path.
type CommandName struct {
	value string
}

// ParseCommandName validates a logical command name. Path separators are
// forbidden so user input cannot turn this value into an executable path.
func ParseCommandName(value string) (CommandName, error) {
	if value == "" || value == "." || value == ".." ||
		len(value) > 128 || !utf8.ValidString(value) ||
		strings.ContainsAny(value, "/\\\x00") {
		return CommandName{}, fmt.Errorf("%w: invalid logical command name", ErrInvalidRequest)
	}
	return CommandName{value: value}, nil
}

func (name CommandName) String() string {
	return name.value
}

// WorkspacePath is a canonical slash-separated path relative to the fixed
// launch-time workspace root. The zero value is invalid.
type WorkspacePath struct {
	value string
}

// ParseWorkspacePath validates a workspace-relative working directory. Empty
// input denotes the workspace root and canonicalizes to '.'.
func ParseWorkspacePath(value string) (WorkspacePath, error) {
	if value == "" {
		return WorkspacePath{value: "."}, nil
	}
	if !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 ||
		path.IsAbs(value) || len(value) > 4096 || path.Clean(value) != value {
		return WorkspacePath{}, fmt.Errorf("%w: invalid workspace-relative path", ErrInvalidRequest)
	}
	for _, component := range strings.Split(value, "/") {
		if component == "" || component == "." || component == ".." || len(component) > 255 {
			return WorkspacePath{}, fmt.Errorf("%w: invalid workspace path component", ErrInvalidRequest)
		}
	}
	return WorkspacePath{value: value}, nil
}

func (workspacePath WorkspacePath) String() string {
	return workspacePath.value
}

// StdinMode determines whether stdin accepts streamed writes.
type StdinMode string

const (
	StdinClosed StdinMode = "closed"
	StdinStream StdinMode = "stream"
)

// SpawnRequest contains no sandbox, tenant, workspace identity, raw host path,
// mount, device, or environment authority. Those values are fixed by trusted
// launch-time Config.
type SpawnRequest struct {
	RequestID    string
	ProcessID    string
	InvocationID string

	Command          CommandName
	Arguments        []string
	WorkingDirectory WorkspacePath

	StdinMode        StdinMode
	OutputLimitBytes int64
	Deadline         time.Time
}

// LaunchAuthority fixes sandbox identity and generation before command traffic
// is accepted. It is trusted executord/bootstrap input, not a SpawnRequest.
type LaunchAuthority struct {
	SandboxID  string
	Generation uint64
}

// Config contains trusted launch-time paths and bounded stream settings.
type Config struct {
	Authority LaunchAuthority

	WorkspaceRoot string
	Commands      map[string]string
	Runner        Runner

	ReplayLimitBytes  int
	ReplayLimitEvents int
	SubscriberBuffer  int
	ReadChunkBytes    int

	// UnattendedOutputGrace bounds how long a process with no attachment may
	// be paused because its replay window is full of output no client has
	// read. It runs from the process start, or from the moment the last
	// attachment ended. Within it the window drops nothing, so a client that
	// attaches, or re-attaches, in time misses no output; after it the
	// process runs on and the window keeps only the newest events. Zero
	// selects DefaultUnattendedOutputGrace.
	UnattendedOutputGrace time.Duration

	// ToolEnvironment holds trusted launch-time NAME=value entries that
	// override, by name, the fixed ToolBaseEnvironment of every tool process.
	// A launcher whose sandbox differs from the base (for example one with no
	// /scratch mount for HOME) states the difference here.
	ToolEnvironment []string

	// MaximumAttachments bounds outstanding attachments across all processes,
	// including completed replay streams until Close. Zero selects 64.
	MaximumAttachments int

	// TerminalRetention is how long a finished process keeps its record,
	// result and replay buffer for Wait, Attach and Spawn deduplication.
	// Zero selects DefaultTerminalRetention.
	TerminalRetention time.Duration
	// MaximumTerminalProcesses bounds the finished process records retained
	// at once; the oldest is evicted first. Zero selects
	// DefaultMaximumTerminalProcesses.
	MaximumTerminalProcesses int
	// MaximumTerminalReplayBytes bounds the replay output that finished
	// process records retain together; the oldest is evicted first. Zero
	// selects DefaultMaximumTerminalReplayBytes.
	MaximumTerminalReplayBytes int
	// Clock supplies the time used for terminal results and retention.
	// Nil selects time.Now.
	Clock func() time.Time
}

const (
	DefaultTerminalRetention        = 10 * time.Minute
	DefaultMaximumTerminalProcesses = 256
	// DefaultUnattendedOutputGrace covers the gap between Spawn and the first
	// Attach, and between two attachments, including one retried request at
	// the transport's default deadline.
	DefaultUnattendedOutputGrace = 30 * time.Second

	// DefaultMaximumTerminalReplayBytes keeps finished replay buffers well
	// inside a sandbox memory limit: 16 full 1 MiB buffers at sandboxd's
	// default replay limit, instead of up to 256.
	DefaultMaximumTerminalReplayBytes = 16 << 20
)

// ProcessContainment names the kill domain a runner gives each tool process.
// sandboxd reports it in the protocol handshake so a client can tell whether
// descendants that leave the process group are still contained.
type ProcessContainment string

const (
	// ProcessContainmentProcessGroup: cancel, deadline and release reach the
	// process group only; a descendant that calls setsid escapes them.
	ProcessContainmentProcessGroup ProcessContainment = "process-group"
	// ProcessContainmentCgroup: each process has its own cgroup v2 kill domain.
	ProcessContainmentCgroup ProcessContainment = "cgroup"
	// ProcessContainmentGVisor scopes signals to a whole runsc container.
	ProcessContainmentGVisor ProcessContainment = "gvisor-sandbox"
)

// ProcessSignal always targets the runner's process group abstraction.
type ProcessSignal string

const (
	SignalInterrupt ProcessSignal = "interrupt"
	SignalTerminate ProcessSignal = "terminate"
	SignalKill      ProcessSignal = "kill"
	SignalCancel    ProcessSignal = "cancel"
)

// ExitReason classifies a terminal process result independently of an OS PID.
type ExitReason string

const (
	ExitReasonExited      ExitReason = "exited"
	ExitReasonFailed      ExitReason = "failed"
	ExitReasonSignaled    ExitReason = "signaled"
	ExitReasonCanceled    ExitReason = "canceled"
	ExitReasonDeadline    ExitReason = "deadline"
	ExitReasonOutputLimit ExitReason = "output-limit"
	ExitReasonFenced      ExitReason = "fenced"
)

// RunResult is the trusted runner's raw terminal result.
type RunResult struct {
	ExitCode int
	Signal   ProcessSignal
	Error    string
}

// ProcessResult is the stable supervisor terminal result.
type ProcessResult struct {
	Reason     ExitReason
	ExitCode   int
	Signal     ProcessSignal
	Error      string
	FinishedAt time.Time
}

// EventType identifies one ordered process stream event.
type EventType string

const (
	EventStarted EventType = "started"
	EventStdout  EventType = "stdout"
	EventStderr  EventType = "stderr"
	EventError   EventType = "error"
	EventExit    EventType = "exit"
)

// ProcessEvent has a process-global, strictly increasing sequence number.
type ProcessEvent struct {
	Sequence   uint64
	Type       EventType
	Data       []byte
	Error      string
	Result     ProcessResult
	OccurredAt time.Time
}

// ProcessHandle is opaque and bound to one supervisor instance and launch
// generation. OS PIDs are never exposed as authority.
type ProcessHandle struct {
	supervisorID uint64
	recordID     uint64
	generation   uint64
}

func (handle ProcessHandle) Generation() uint64 {
	return handle.generation
}

func (handle ProcessHandle) IsZero() bool {
	return handle == ProcessHandle{}
}

func (handle ProcessHandle) String() string {
	if handle.IsZero() {
		return "process-handle<zero>"
	}
	return fmt.Sprintf("process-handle<generation=%d>", handle.generation)
}

// SpawnResult reports whether an idempotent request reused an existing
// process identity.
type SpawnResult struct {
	Handle ProcessHandle
	Reused bool
}

// Attachment is a bounded event stream. A client that stops reading pauses
// the process output: the supervisor stops reading the process pipes, so the
// process blocks in its next write, until the client reads, closes, or its
// context ends. Output is paused in the same way while no client is attached
// and the replay window is full, for at most Config.UnattendedOutputGrace, so
// attaching after Spawn or re-attaching from the last sequence misses nothing.
// Only when the output of a terminated process must be cut off while the
// client still lags is it disconnected with ErrOutputBackpressure on Done; it
// can then reconnect using its last sequence.
// Call Close even after Events ends to release the attachment's capacity.
// Close discards any unread events; retained process history can be replayed.
type Attachment struct {
	Events <-chan ProcessEvent
	Done   <-chan error

	closeOnce sync.Once
	close     func()
}

func (attachment *Attachment) Close() {
	if attachment == nil {
		return
	}
	attachment.closeOnce.Do(attachment.close)
}

// RunSpec is trusted input produced only after Supervisor resolves logical
// request fields against launch-time roots and allowlists.
type RunSpec struct {
	ExecutablePath   string
	Arguments        []string
	WorkingDirectory string
	StdinMode        StdinMode
	// Environment holds trusted NAME=value entries that override, by name,
	// the fixed ToolBaseEnvironment. Nothing else reaches the process: the
	// supervisor's own environment is never inherited.
	Environment []string
}

// ProcessStdin is the runner-owned input pipe. WriteContext must return promptly
// when its context is canceled; it returns 0 and the context error only when
// no byte of the chunk was delivered, which leaves the input usable. Close must
// also interrupt an ongoing write without waiting for that write to release a
// lock.
type ProcessStdin interface {
	WriteContext(context.Context, []byte) (int, error)
	Close() error
}

// RunningProcess is the minimum process-group abstraction shared by the
// deterministic fake and development os/exec runner.
type RunningProcess interface {
	Stdin() ProcessStdin
	Stdout() io.ReadCloser
	Stderr() io.ReadCloser
	SignalGroup(ProcessSignal) error
	Wait() RunResult
	// Release ends every descendant still running and frees the runner's
	// per-process resources. The supervisor calls it once, after Wait has
	// returned and the output streams have finished.
	Release()
}

// Runner starts a process from a trusted, fully resolved RunSpec.
type Runner interface {
	Start(context.Context, RunSpec) (RunningProcess, error)
}
