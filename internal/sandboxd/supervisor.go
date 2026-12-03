package sandboxd

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const spawnDigestDomain = "circulusd.sandboxd.spawn-request.v1\x00"

var supervisorSequence atomic.Uint64

// Supervisor owns all process identity and event state for one launch-time
// sandbox authority.
type Supervisor struct {
	mu sync.Mutex

	supervisorID uint64
	sandboxID    string
	generation   uint64
	fenced       bool

	workspaceRoot   string
	commands        map[string]string
	toolEnvironment []string
	runner          Runner

	replayLimitBytes  int
	replayLimitEvents int
	subscriberBuffer  int
	readChunkBytes    int
	unattendedGrace   time.Duration
	attachmentSlots   chan struct{}

	clock             func() time.Time
	terminalRetention time.Duration
	maximumTerminal   int
	// maximumTerminalBytes bounds terminalBytes, the replay bytes held by
	// the records in terminalOrder.
	maximumTerminalBytes int
	terminalBytes        int

	nextRecordID uint64
	processes    map[uint64]*processRecord
	requests     map[string]spawnIdentity
	processIDs   map[string]spawnIdentity
	inflightReq  map[string]*spawnCall
	inflightProc map[string]*spawnCall
	// terminalOrder lists finished records in the order they finished, which
	// is also the order their retention expires.
	terminalOrder []*processRecord
}

type spawnIdentity struct {
	digest [sha256.Size]byte
	handle ProcessHandle
}

type spawnCall struct {
	digest    [sha256.Size]byte
	requestID string
	processID string
	done      chan struct{}
	result    SpawnResult
	err       error
}

type processRecord struct {
	mu        sync.Mutex
	stdinGate chan struct{}
	controlMu sync.Mutex

	handle    ProcessHandle
	requestID string
	processID string
	running   RunningProcess
	stdin     ProcessStdin

	stdinMode   StdinMode
	stdinClosed bool

	nextSequence uint64
	replay       []ProcessEvent
	replayBytes  int

	nextSubscriberID uint64
	subscribers      map[uint64]*eventSubscriber

	outputBytes int64
	outputLimit int64
	// outputPaused counts output streams waiting for subscriber room.
	outputPaused atomic.Int32
	// roomChanged is closed and replaced, under mu, when output may have
	// become publishable other than by a subscriber reading: a subscriber
	// arrived or left, or the output streams were detached.
	roomChanged chan struct{}
	// unattendedSince is when the process last had no subscriber: its start,
	// or the moment its last subscriber left. Guarded by mu.
	unattendedSince time.Time

	terminationReason ExitReason
	terminationSignal ProcessSignal
	terminal          bool
	result            ProcessResult
	done              chan struct{}
	// terminalAt and terminalBytes are guarded by Supervisor.mu.
	terminalAt time.Time
	// terminalBytes is the size of the replay buffer the finished record
	// keeps; the exit event is the last one, so it no longer changes.
	terminalBytes int
}

type eventSubscriber struct {
	id     uint64
	events chan ProcessEvent
	// queued is the sequence of the newest event put on events, or the
	// attach cursor before any. Queued events are consecutive, so the
	// subscriber's reader has taken everything up to queued-len(events).
	queued   uint64
	done     chan error
	closed   chan struct{}
	finished bool
	released bool
}

// NewSupervisor validates and snapshots trusted launch configuration.
func NewSupervisor(config Config) (*Supervisor, error) {
	if config.Authority.SandboxID == "" ||
		!utf8.ValidString(config.Authority.SandboxID) ||
		strings.IndexByte(config.Authority.SandboxID, 0) >= 0 {
		return nil, fmt.Errorf("%w: invalid sandbox identity", ErrInvalidConfig)
	}
	if config.Authority.Generation == 0 {
		return nil, fmt.Errorf("%w: generation must be positive", ErrInvalidConfig)
	}
	if config.Runner == nil {
		return nil, fmt.Errorf("%w: runner is required", ErrInvalidConfig)
	}
	if config.WorkspaceRoot == "" || !filepath.IsAbs(config.WorkspaceRoot) ||
		filepath.Clean(config.WorkspaceRoot) != config.WorkspaceRoot ||
		strings.IndexByte(config.WorkspaceRoot, 0) >= 0 {
		return nil, fmt.Errorf("%w: workspace root must be a canonical absolute path", ErrInvalidConfig)
	}
	if config.ReplayLimitBytes <= 0 || config.ReplayLimitEvents <= 0 ||
		config.SubscriberBuffer <= 0 || config.ReadChunkBytes <= 0 {
		return nil, fmt.Errorf("%w: stream limits must be positive", ErrInvalidConfig)
	}
	toolEnvironment := make([]string, 0, len(config.ToolEnvironment))
	toolEnvironmentNames := make(map[string]struct{}, len(config.ToolEnvironment))
	for _, entry := range config.ToolEnvironment {
		name, _, found := strings.Cut(entry, "=")
		if _, repeated := toolEnvironmentNames[name]; !found || name == "" || repeated ||
			!utf8.ValidString(entry) || strings.IndexByte(entry, 0) >= 0 {
			return nil, fmt.Errorf("%w: tool environment entries must be unique NAME=value strings", ErrInvalidConfig)
		}
		toolEnvironmentNames[name] = struct{}{}
		toolEnvironment = append(toolEnvironment, entry)
	}
	if config.MaximumAttachments < 0 {
		return nil, fmt.Errorf("%w: maximum attachments must not be negative", ErrInvalidConfig)
	}
	if config.MaximumAttachments == 0 {
		config.MaximumAttachments = 64
	}
	if config.UnattendedOutputGrace < 0 {
		return nil, fmt.Errorf("%w: unattended output grace must not be negative", ErrInvalidConfig)
	}
	if config.UnattendedOutputGrace == 0 {
		config.UnattendedOutputGrace = DefaultUnattendedOutputGrace
	}
	if config.TerminalRetention < 0 || config.MaximumTerminalProcesses < 0 || config.MaximumTerminalReplayBytes < 0 {
		return nil, fmt.Errorf("%w: terminal process retention must not be negative", ErrInvalidConfig)
	}
	if config.TerminalRetention == 0 {
		config.TerminalRetention = DefaultTerminalRetention
	}
	if config.MaximumTerminalProcesses == 0 {
		config.MaximumTerminalProcesses = DefaultMaximumTerminalProcesses
	}
	if config.MaximumTerminalReplayBytes == 0 {
		config.MaximumTerminalReplayBytes = DefaultMaximumTerminalReplayBytes
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}

	commands := make(map[string]string, len(config.Commands))
	for name, executablePath := range config.Commands {
		parsed, err := ParseCommandName(name)
		if err != nil || parsed.String() != name {
			return nil, fmt.Errorf("%w: invalid command allowlist key %q", ErrInvalidConfig, name)
		}
		if executablePath == "" || !filepath.IsAbs(executablePath) ||
			filepath.Clean(executablePath) != executablePath ||
			strings.IndexByte(executablePath, 0) >= 0 {
			return nil, fmt.Errorf("%w: command %q has an invalid executable path", ErrInvalidConfig, name)
		}
		commands[name] = executablePath
	}

	return &Supervisor{
		supervisorID:      supervisorSequence.Add(1),
		sandboxID:         config.Authority.SandboxID,
		generation:        config.Authority.Generation,
		workspaceRoot:     config.WorkspaceRoot,
		commands:          commands,
		toolEnvironment:   toolEnvironment,
		runner:            config.Runner,
		replayLimitBytes:  config.ReplayLimitBytes,
		replayLimitEvents: config.ReplayLimitEvents,
		subscriberBuffer:  config.SubscriberBuffer,
		readChunkBytes:    config.ReadChunkBytes,
		unattendedGrace:   config.UnattendedOutputGrace,
		attachmentSlots:   make(chan struct{}, config.MaximumAttachments),
		clock:             config.Clock,
		terminalRetention: config.TerminalRetention,
		maximumTerminal:   config.MaximumTerminalProcesses,
		processes:         make(map[uint64]*processRecord),
		requests:          make(map[string]spawnIdentity),
		processIDs:        make(map[string]spawnIdentity),
		inflightReq:       make(map[string]*spawnCall),
		inflightProc:      make(map[string]*spawnCall),

		maximumTerminalBytes: config.MaximumTerminalReplayBytes,
	}, nil
}

// ProcessContainment reports the kill domain the runner gives each process,
// or "" when the runner does not say.
func (supervisor *Supervisor) ProcessContainment() ProcessContainment {
	if reporter, ok := supervisor.runner.(interface{ ProcessContainment() ProcessContainment }); ok {
		return reporter.ProcessContainment()
	}
	return ""
}

// LaunchAuthority returns the supervisor's current launch identity. Callers
// use it only to bind a private transport to the exact supervisor instance;
// command payloads cannot replace this authority.
func (supervisor *Supervisor) LaunchAuthority() LaunchAuthority {
	if supervisor == nil {
		return LaunchAuthority{}
	}
	supervisor.mu.Lock()
	defer supervisor.mu.Unlock()
	return LaunchAuthority{
		SandboxID:  supervisor.sandboxID,
		Generation: supervisor.generation,
	}
}

// Now returns the supervisor's clock reading. The private transport uses it
// so that its receipt retention and the supervisor's record retention share
// one time source.
func (supervisor *Supervisor) Now() time.Time {
	return supervisor.clock()
}

// Spawn starts or idempotently returns a process for the request/process ID
// pair. Concurrent duplicates share one runner start. The request and process
// IDs stay reserved only while the process record is retained: once a
// finished record is evicted, a repeated request starts a new process, so
// callers must not reuse those IDs after the retention window.
func (supervisor *Supervisor) Spawn(
	ctx context.Context,
	request SpawnRequest,
) (SpawnResult, error) {
	if err := ctx.Err(); err != nil {
		return SpawnResult{}, err
	}

	identifiers := []struct {
		name  string
		value string
	}{
		{name: "request", value: request.RequestID},
		{name: "process", value: request.ProcessID},
		{name: "invocation", value: request.InvocationID},
	}
	for _, identifier := range identifiers {
		if identifier.value == "" || len(identifier.value) > 256 ||
			!utf8.ValidString(identifier.value) || strings.IndexByte(identifier.value, 0) >= 0 {
			return SpawnResult{}, fmt.Errorf("%w: invalid %s ID", ErrInvalidRequest, identifier.name)
		}
	}
	if request.Command.value == "" || request.WorkingDirectory.value == "" {
		return SpawnResult{}, fmt.Errorf("%w: command and working directory must be parsed", ErrInvalidRequest)
	}
	if request.StdinMode != StdinClosed && request.StdinMode != StdinStream {
		return SpawnResult{}, fmt.Errorf("%w: unsupported stdin mode %q", ErrInvalidRequest, request.StdinMode)
	}
	if request.OutputLimitBytes <= 0 {
		return SpawnResult{}, fmt.Errorf("%w: output limit must be positive", ErrInvalidRequest)
	}
	if len(request.Arguments) > 4096 {
		return SpawnResult{}, fmt.Errorf("%w: too many command arguments", ErrInvalidRequest)
	}
	argumentBytes := 0
	for _, argument := range request.Arguments {
		if !utf8.ValidString(argument) || strings.IndexByte(argument, 0) >= 0 {
			return SpawnResult{}, fmt.Errorf("%w: argument is not a valid process string", ErrInvalidRequest)
		}
		argumentBytes += len(argument)
		if argumentBytes > 1<<20 {
			return SpawnResult{}, fmt.Errorf("%w: command arguments exceed one MiB", ErrInvalidRequest)
		}
	}

	requestHash := sha256.New()
	_, _ = requestHash.Write([]byte(spawnDigestDomain))
	writeString := func(value string) {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		_, _ = requestHash.Write(length[:])
		_, _ = requestHash.Write([]byte(value))
	}
	writeString(request.RequestID)
	writeString(request.ProcessID)
	writeString(request.InvocationID)
	writeString(request.Command.value)
	writeString(request.WorkingDirectory.value)
	writeString(string(request.StdinMode))
	var fixed [8]byte
	binary.BigEndian.PutUint64(fixed[:], uint64(request.OutputLimitBytes))
	_, _ = requestHash.Write(fixed[:])
	binary.BigEndian.PutUint64(fixed[:], uint64(request.Deadline.UnixNano()))
	_, _ = requestHash.Write(fixed[:])
	var argumentCount [4]byte
	binary.BigEndian.PutUint32(argumentCount[:], uint32(len(request.Arguments)))
	_, _ = requestHash.Write(argumentCount[:])
	for _, argument := range request.Arguments {
		writeString(argument)
	}
	var requestDigest [sha256.Size]byte
	copy(requestDigest[:], requestHash.Sum(nil))

	supervisor.mu.Lock()
	if supervisor.fenced {
		supervisor.mu.Unlock()
		return SpawnResult{}, ErrSandboxFenced
	}
	supervisor.evictTerminalLocked()
	if identity, exists := supervisor.requests[request.RequestID]; exists {
		if identity.digest != requestDigest {
			supervisor.mu.Unlock()
			return SpawnResult{}, fmt.Errorf("%w: request ID %q", ErrIDConflict, request.RequestID)
		}
		supervisor.mu.Unlock()
		return SpawnResult{Handle: identity.handle, Reused: true}, nil
	}
	if identity, exists := supervisor.processIDs[request.ProcessID]; exists {
		if identity.digest != requestDigest {
			supervisor.mu.Unlock()
			return SpawnResult{}, fmt.Errorf("%w: process ID %q", ErrIDConflict, request.ProcessID)
		}
		supervisor.mu.Unlock()
		return SpawnResult{Handle: identity.handle, Reused: true}, nil
	}
	if call := supervisor.inflightReq[request.RequestID]; call != nil {
		if call.digest != requestDigest {
			supervisor.mu.Unlock()
			return SpawnResult{}, fmt.Errorf("%w: in-flight request ID %q", ErrIDConflict, request.RequestID)
		}
		supervisor.mu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return SpawnResult{}, call.err
			}
			result := call.result
			result.Reused = true
			return result, nil
		case <-ctx.Done():
			return SpawnResult{}, ctx.Err()
		}
	}
	if call := supervisor.inflightProc[request.ProcessID]; call != nil {
		if call.digest != requestDigest {
			supervisor.mu.Unlock()
			return SpawnResult{}, fmt.Errorf("%w: in-flight process ID %q", ErrIDConflict, request.ProcessID)
		}
		supervisor.mu.Unlock()
		select {
		case <-call.done:
			if call.err != nil {
				return SpawnResult{}, call.err
			}
			result := call.result
			result.Reused = true
			return result, nil
		case <-ctx.Done():
			return SpawnResult{}, ctx.Err()
		}
	}

	executablePath, allowed := supervisor.commands[request.Command.value]
	if !allowed {
		supervisor.mu.Unlock()
		return SpawnResult{}, fmt.Errorf("%w: %q", ErrCommandNotAllowed, request.Command.value)
	}
	call := &spawnCall{
		digest:    requestDigest,
		requestID: request.RequestID,
		processID: request.ProcessID,
		done:      make(chan struct{}),
	}
	supervisor.inflightReq[request.RequestID] = call
	supervisor.inflightProc[request.ProcessID] = call
	workspaceRoot := supervisor.workspaceRoot
	runner := supervisor.runner
	environment := append([]string(nil), supervisor.toolEnvironment...)
	supervisor.mu.Unlock()

	arguments := append([]string(nil), request.Arguments...)
	workingDirectory := workspaceRoot
	if request.WorkingDirectory.value != "." {
		workingDirectory = filepath.Join(workspaceRoot, filepath.FromSlash(request.WorkingDirectory.value))
	}
	running, startErr := runner.Start(ctx, RunSpec{
		ExecutablePath:   executablePath,
		Arguments:        arguments,
		WorkingDirectory: workingDirectory,
		StdinMode:        request.StdinMode,
		Environment:      environment,
	})
	if startErr != nil {
		supervisor.mu.Lock()
		call.err = startErr
		delete(supervisor.inflightReq, request.RequestID)
		delete(supervisor.inflightProc, request.ProcessID)
		close(call.done)
		supervisor.mu.Unlock()
		return SpawnResult{}, startErr
	}

	supervisor.mu.Lock()
	if supervisor.fenced {
		call.err = ErrSandboxFenced
		delete(supervisor.inflightReq, request.RequestID)
		delete(supervisor.inflightProc, request.ProcessID)
		close(call.done)
		supervisor.mu.Unlock()
		_ = running.SignalGroup(SignalKill)
		_ = running.Stdout().Close()
		_ = running.Stderr().Close()
		go func() {
			running.Wait()
			running.Release()
		}()
		return SpawnResult{}, ErrSandboxFenced
	}
	supervisor.nextRecordID++
	handle := ProcessHandle{
		supervisorID: supervisor.supervisorID,
		recordID:     supervisor.nextRecordID,
		generation:   supervisor.generation,
	}
	record := &processRecord{
		handle:      handle,
		requestID:   request.RequestID,
		processID:   request.ProcessID,
		running:     running,
		stdin:       running.Stdin(),
		stdinGate:   make(chan struct{}, 1),
		stdinMode:   request.StdinMode,
		outputLimit: request.OutputLimitBytes,
		subscribers: make(map[uint64]*eventSubscriber),
		roomChanged: make(chan struct{}),
		done:        make(chan struct{}),
		// The grace for a first Attach starts when the process does.
		unattendedSince: time.Now(),
	}
	if request.StdinMode == StdinClosed {
		record.stdinClosed = true
		_ = record.stdin.Close()
	}
	supervisor.processes[handle.recordID] = record
	supervisor.mu.Unlock()

	supervisor.publish(record, ProcessEvent{Type: EventStarted})
	stdout := &detachableStream{ReadCloser: running.Stdout()}
	stderr := &detachableStream{ReadCloser: running.Stderr()}
	var streams sync.WaitGroup
	streams.Add(2)
	go func() {
		defer streams.Done()
		supervisor.consumeStream(record, stdout, EventStdout)
	}()
	go func() {
		defer streams.Done()
		supervisor.consumeStream(record, stderr, EventStderr)
	}()
	streamsDone := make(chan struct{})
	go func() {
		streams.Wait()
		close(streamsDone)
	}()
	go func() {
		// Wait for the leader while its output drains. Descendants can hold
		// the pipes open indefinitely, so draining after exit is bounded:
		// the process is killed, as a deadline would, and pipes held beyond
		// the kill's reach (for example after setsid without a process
		// cgroup) are detached.
		runResult := running.Wait()
		if !supervisor.awaitOutput(record, streamsDone, exitedOutputDrainTimeout) {
			_ = running.SignalGroup(SignalKill)
			if !supervisor.awaitOutput(record, streamsDone, killedOutputDrainTimeout) {
				stdout.detach()
				stderr.detach()
				record.mu.Lock()
				signalRoomLocked(record)
				record.mu.Unlock()
				<-streamsDone
			}
		}
		// No descendant outlives the process once it is reported finished.
		running.Release()

		record.stdinGate <- struct{}{}
		if !record.stdinClosed {
			record.stdinClosed = true
			_ = record.stdin.Close()
		}
		<-record.stdinGate

		finishedAt := supervisor.clock()
		record.mu.Lock()
		reason := record.terminationReason
		signal := record.terminationSignal
		if reason == "" {
			switch {
			case runResult.Signal != "":
				reason = ExitReasonSignaled
				signal = runResult.Signal
			case runResult.Error != "":
				reason = ExitReasonFailed
			default:
				reason = ExitReasonExited
			}
		}
		record.result = ProcessResult{
			Reason:     reason,
			ExitCode:   runResult.ExitCode,
			Signal:     signal,
			Error:      runResult.Error,
			FinishedAt: finishedAt.UTC(),
		}
		record.terminal = true
		result := record.result
		supervisor.publishLocked(record, ProcessEvent{Type: EventExit, Result: result})
		replayBytes := record.replayBytes
		record.mu.Unlock()

		// Queue for eviction before Wait returns, so a caller that observed
		// the exit also observes the retention bound. terminalAt is stamped
		// under supervisor.mu to keep terminalOrder in clock order.
		supervisor.mu.Lock()
		record.terminalAt = supervisor.clock()
		record.terminalBytes = replayBytes
		supervisor.terminalBytes += replayBytes
		supervisor.terminalOrder = append(supervisor.terminalOrder, record)
		supervisor.evictTerminalLocked()
		supervisor.mu.Unlock()
		close(record.done)
	}()
	if !request.Deadline.IsZero() {
		go func() {
			delay := time.Until(request.Deadline)
			if delay < 0 {
				delay = 0
			}
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-timer.C:
				_ = supervisor.terminate(record, ExitReasonDeadline, SignalKill)
			case <-record.done:
			}
		}()
	}

	supervisor.mu.Lock()
	identity := spawnIdentity{digest: requestDigest, handle: handle}
	if supervisor.processes[handle.recordID] == record {
		// A process that already finished and was evicted reserves nothing.
		supervisor.requests[request.RequestID] = identity
		supervisor.processIDs[request.ProcessID] = identity
	}
	call.result = SpawnResult{Handle: handle}
	delete(supervisor.inflightReq, request.RequestID)
	delete(supervisor.inflightProc, request.ProcessID)
	close(call.done)
	result := call.result
	supervisor.mu.Unlock()
	return result, nil
}

// Attach returns retained events after the caller's last observed sequence and
// registers for live events when the process is still running.
func (supervisor *Supervisor) Attach(
	ctx context.Context,
	handle ProcessHandle,
	afterSequence uint64,
) (*Attachment, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	record, err := supervisor.processForHandle(handle)
	if err != nil {
		return nil, err
	}

	record.mu.Lock()
	if afterSequence > record.nextSequence {
		record.mu.Unlock()
		return nil, ErrInvalidCursor
	}
	if len(record.replay) > 0 {
		oldest := record.replay[0].Sequence
		if afterSequence < oldest-1 {
			record.mu.Unlock()
			return nil, ErrReplayUnavailable
		}
	} else if afterSequence < record.nextSequence {
		record.mu.Unlock()
		return nil, ErrReplayUnavailable
	}
	// Reserve before copying replay. A terminal stream still owns its queued
	// bytes, so completion alone must not release this global capacity slot.
	select {
	case supervisor.attachmentSlots <- struct{}{}:
	default:
		record.mu.Unlock()
		return nil, ErrAttachmentLimit
	}
	replay := make([]ProcessEvent, 0, len(record.replay))
	for _, event := range record.replay {
		if event.Sequence > afterSequence {
			replay = append(replay, cloneProcessEvent(event))
		}
	}
	record.nextSubscriberID++
	subscriber := &eventSubscriber{
		id:     record.nextSubscriberID,
		events: make(chan ProcessEvent, len(replay)+supervisor.subscriberBuffer+reservedControlEvents),
		queued: afterSequence,
		done:   make(chan error, 1),
		closed: make(chan struct{}),
	}
	for _, event := range replay {
		subscriber.events <- event
		subscriber.queued = event.Sequence
	}
	if record.terminal {
		supervisor.finishSubscriber(record, subscriber, nil)
	} else {
		record.subscribers[subscriber.id] = subscriber
		// Output paused for want of a subscriber can flow to this one.
		signalRoomLocked(record)
	}
	record.mu.Unlock()

	attachment := &Attachment{
		Events: subscriber.events,
		Done:   subscriber.done,
		close: func() {
			supervisor.closeAttachment(record, subscriber, nil)
		},
	}
	if ctx.Done() != nil {
		go supervisor.watchAttachment(ctx, record, subscriber)
	}
	return attachment, nil
}

func (supervisor *Supervisor) watchAttachment(ctx context.Context, record *processRecord, subscriber *eventSubscriber) {
	select {
	case <-ctx.Done():
		supervisor.closeAttachment(record, subscriber, ctx.Err())
	case <-subscriber.closed:
		// Close releases the queued data and capacity, independently of when
		// the process finishes or the caller reads the terminal error.
	}
}

func (supervisor *Supervisor) closeAttachment(record *processRecord, subscriber *eventSubscriber, err error) {
	record.mu.Lock()
	defer record.mu.Unlock()
	if subscriber.released {
		return
	}
	supervisor.finishSubscriber(record, subscriber, err)
	// Empty the closed queue before reusing its slot. Merely closing the
	// channel leaves copied payloads retained by callers holding Attachment.
	for range subscriber.events {
	}
	subscriber.released = true
	close(subscriber.closed)
	<-supervisor.attachmentSlots
}

// WriteStdin serializes writes so each call remains contiguous. A write that
// ends with its context before any byte reached the process leaves stdin open,
// so the chunk can be sent again. Any other failed or partial write closes
// stdin: its delivered prefix cannot safely be retried.
func (supervisor *Supervisor) WriteStdin(
	ctx context.Context,
	handle ProcessHandle,
	data []byte,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	record, err := supervisor.processForHandle(handle)
	if err != nil {
		return err
	}
	select {
	case record.stdinGate <- struct{}{}:
		defer func() { <-record.stdinGate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if record.stdinMode != StdinStream || record.stdinClosed {
		return ErrStdinClosed
	}
	record.mu.Lock()
	terminal := record.terminal
	record.mu.Unlock()
	if terminal {
		return ErrProcessExited
	}
	written, err := record.stdin.WriteContext(ctx, data)
	if err != nil && written == 0 && ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return err
	}
	if err != nil || written != len(data) {
		record.stdinClosed = true
		_ = record.stdin.Close()
		if err != nil {
			return err
		}
		return io.ErrShortWrite
	}
	return nil
}

// CloseStdin is idempotent and serialized with concurrent writes.
func (supervisor *Supervisor) CloseStdin(ctx context.Context, handle ProcessHandle) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	record, err := supervisor.processForHandle(handle)
	if err != nil {
		return err
	}
	select {
	case record.stdinGate <- struct{}{}:
		defer func() { <-record.stdinGate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if record.stdinClosed {
		return nil
	}
	record.stdinClosed = true
	return record.stdin.Close()
}

// Signal targets the process group abstraction. Cancel and kill remain
// idempotent after process exit.
func (supervisor *Supervisor) Signal(
	ctx context.Context,
	handle ProcessHandle,
	signal ProcessSignal,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if signal != SignalInterrupt && signal != SignalTerminate &&
		signal != SignalKill && signal != SignalCancel {
		return ErrInvalidSignal
	}
	record, err := supervisor.processForHandle(handle)
	if err != nil {
		return err
	}
	reason := ExitReason("")
	if signal == SignalCancel {
		reason = ExitReasonCanceled
	}
	err = supervisor.terminate(record, reason, signal)
	if errors.Is(err, ErrProcessExited) && (signal == SignalCancel || signal == SignalKill) {
		return nil
	}
	return err
}

// Wait supports any number of concurrent callers and never consumes the
// terminal result.
func (supervisor *Supervisor) Wait(
	ctx context.Context,
	handle ProcessHandle,
) (ProcessResult, error) {
	if err := ctx.Err(); err != nil {
		return ProcessResult{}, err
	}
	record, err := supervisor.processForHandle(handle)
	if err != nil {
		return ProcessResult{}, err
	}
	select {
	case <-record.done:
		record.mu.Lock()
		result := record.result
		record.mu.Unlock()
		return result, nil
	case <-ctx.Done():
		return ProcessResult{}, ctx.Err()
	}
}

// Fence monotonically invalidates every issued handle, kills active process
// groups, and permanently denies new admission to this sandbox instance.
func (supervisor *Supervisor) Fence(generation uint64) error {
	supervisor.mu.Lock()
	if generation <= supervisor.generation {
		supervisor.mu.Unlock()
		return ErrInvalidGeneration
	}
	supervisor.generation = generation
	supervisor.fenced = true
	records := make([]*processRecord, 0, len(supervisor.processes))
	for _, record := range supervisor.processes {
		records = append(records, record)
	}
	supervisor.mu.Unlock()

	for _, record := range records {
		_ = supervisor.terminate(record, ExitReasonFenced, SignalKill)
	}
	return nil
}

// Expired reports whether handle names a process this supervisor issued
// whose finished record has since been evicted.
func (supervisor *Supervisor) Expired(handle ProcessHandle) bool {
	_, err := supervisor.processForHandle(handle)
	return errors.Is(err, ErrProcessExpired)
}

func (supervisor *Supervisor) processForHandle(handle ProcessHandle) (*processRecord, error) {
	supervisor.mu.Lock()
	defer supervisor.mu.Unlock()
	if handle.IsZero() || handle.supervisorID != supervisor.supervisorID {
		return nil, ErrUnknownProcess
	}
	if handle.generation != supervisor.generation {
		return nil, ErrStaleGeneration
	}
	supervisor.evictTerminalLocked()
	record := supervisor.processes[handle.recordID]
	if record == nil || record.handle != handle {
		if record == nil && handle.recordID != 0 && handle.recordID <= supervisor.nextRecordID {
			// Record IDs are never reused, so an issued ID without a record
			// was evicted after it finished.
			return nil, ErrProcessExpired
		}
		return nil, ErrUnknownProcess
	}
	return record, nil
}

// evictTerminalLocked drops finished records whose retention has elapsed, and
// the oldest finished records beyond the retained count or replay bytes,
// together with their replay buffers and request/process ID reservations. The
// newest finished record is never evicted for its size alone. Callers hold
// supervisor.mu.
func (supervisor *Supervisor) evictTerminalLocked() {
	if len(supervisor.terminalOrder) == 0 {
		return
	}
	now := supervisor.clock()
	evicted := 0
	for _, record := range supervisor.terminalOrder {
		retained := len(supervisor.terminalOrder) - evicted
		if retained <= supervisor.maximumTerminal &&
			(supervisor.terminalBytes <= supervisor.maximumTerminalBytes || retained == 1) &&
			now.Before(record.terminalAt.Add(supervisor.terminalRetention)) {
			break
		}
		supervisor.terminalBytes -= record.terminalBytes
		delete(supervisor.processes, record.handle.recordID)
		if identity, exists := supervisor.requests[record.requestID]; exists && identity.handle == record.handle {
			delete(supervisor.requests, record.requestID)
		}
		if identity, exists := supervisor.processIDs[record.processID]; exists && identity.handle == record.handle {
			delete(supervisor.processIDs, record.processID)
		}
		evicted++
	}
	if evicted == 0 {
		return
	}
	remaining := copy(supervisor.terminalOrder, supervisor.terminalOrder[evicted:])
	clear(supervisor.terminalOrder[remaining:])
	supervisor.terminalOrder = supervisor.terminalOrder[:remaining]
}

func (supervisor *Supervisor) consumeStream(
	record *processRecord,
	stream *detachableStream,
	eventType EventType,
) {
	defer stream.Close()
	buffer := make([]byte, supervisor.readChunkBytes)
	for {
		count, err := stream.Read(buffer)
		if count > 0 {
			record.mu.Lock()
			remaining := record.outputLimit - record.outputBytes
			accepted := int64(count)
			if accepted > remaining {
				accepted = remaining
			}
			if accepted < 0 {
				accepted = 0
			}
			record.outputBytes += accepted
			record.mu.Unlock()
			if accepted < int64(count) {
				// Kill before a slow reader can delay it; the accepted prefix
				// is still delivered ahead of the exit.
				_ = supervisor.terminate(record, ExitReasonOutputLimit, SignalKill)
			}
			if accepted > 0 {
				data := append([]byte(nil), buffer[:accepted]...)
				supervisor.publishOutput(record, stream, ProcessEvent{Type: eventType, Data: data})
			}
			if accepted < int64(count) {
				return
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				supervisor.publish(record, ProcessEvent{Type: EventError, Error: err.Error()})
			}
			return
		}
	}
}

// exitedOutputDrainTimeout bounds how long output may keep arriving after the
// leader exits. Pipes still open by then are held by descendants; they are
// killed and get killedOutputDrainTimeout to release them. Without a process
// cgroup, holders outside the process group are beyond any supervisor signal.
const (
	exitedOutputDrainTimeout = 2 * time.Second
	killedOutputDrainTimeout = 500 * time.Millisecond
)

// Output paused for a slow subscriber polls for room with this backoff, and
// wakes at once when a subscriber leaves or the streams are detached.
const (
	minimumOutputPausePoll = time.Millisecond
	maximumOutputPausePoll = 50 * time.Millisecond
)

// reservedControlEvents keeps subscriber queue slots, and replay window
// entries, for the events that follow output and are never paused: one error
// per output stream and the exit.
const reservedControlEvents = 3

// awaitOutput waits up to timeout for both output streams to finish. Time
// spent paused for a slow or absent subscriber does not count, unless the
// process was terminated (deadline, cancel, output limit, or fence), so a
// slow or reconnecting reader still receives everything a process wrote
// before it exited.
func (supervisor *Supervisor) awaitOutput(
	record *processRecord,
	streamsDone <-chan struct{},
	timeout time.Duration,
) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-streamsDone:
			return true
		case <-timer.C:
			record.mu.Lock()
			terminated := record.terminationReason != ""
			record.mu.Unlock()
			if terminated || record.outputPaused.Load() == 0 {
				return false
			}
			timer.Reset(timeout)
		}
	}
}

// publishOutput publishes an output event once doing so cannot lose output a
// client may still ask for: every attached subscriber can queue it, and the
// replay window need not drop an event that no reader has taken yet (see
// outputAdmissibleLocked). Until then the stream is not read, so the process
// pauses at its next pipe write instead of losing output. A detached stream
// publishes at once, disconnecting lagging subscribers with
// ErrOutputBackpressure; they can resume from the retained replay.
func (supervisor *Supervisor) publishOutput(record *processRecord, stream *detachableStream, event ProcessEvent) {
	paused := false
	defer func() {
		if paused {
			record.outputPaused.Add(-1)
		}
	}()
	delay := minimumOutputPausePoll
	for {
		record.mu.Lock()
		admissible, graceLeft := supervisor.outputAdmissibleLocked(record, event)
		if stream.detached.Load() || admissible {
			supervisor.publishLocked(record, event)
			record.mu.Unlock()
			return
		}
		changed := record.roomChanged
		record.mu.Unlock()
		if !paused {
			paused = true
			record.outputPaused.Add(1)
		}
		wait := delay
		if graceLeft > 0 && graceLeft < wait {
			wait = graceLeft
		}
		timer := time.NewTimer(wait)
		select {
		case <-changed:
		case <-timer.C:
		}
		timer.Stop()
		delay = min(2*delay, maximumOutputPausePoll)
	}
}

// outputAdmissibleLocked reports whether an output event may be published
// now. With subscribers attached, each must have queue room, and the replay
// window may drop only events every subscriber's reader has already taken, so
// a subscriber that is disconnected can always resume from its last sequence.
// With no subscriber attached, the window drops nothing: a client that has
// yet to attach, or is between two attachments, finds every event it has not
// seen. That pause is bounded: once the process has been unattended for the
// supervisor's grace, output flows again and the window keeps only the newest
// events. graceLeft is the remainder of that bound when it is what the event
// waits for.
func (supervisor *Supervisor) outputAdmissibleLocked(
	record *processRecord,
	event ProcessEvent,
) (admissible bool, graceLeft time.Duration) {
	if len(record.subscribers) == 0 {
		graceLeft = supervisor.unattendedGrace - time.Since(record.unattendedSince)
		if graceLeft <= 0 {
			return true, 0
		}
		if supervisor.outputEvictsUntakenLocked(record, event, 0) {
			return false, graceLeft
		}
		return true, 0
	}
	taken := ^uint64(0)
	for _, subscriber := range record.subscribers {
		if !subscriberHasRoom(subscriber, EventStdout) {
			return false, 0
		}
		taken = min(taken, subscriber.queued-uint64(len(subscriber.events)))
	}
	return !supervisor.outputEvictsUntakenLocked(record, event, taken), 0
}

// outputEvictsUntakenLocked reports whether retaining event would make the
// replay window drop an event with a sequence above taken. Output leaves
// reservedControlEvents of the window's event count free, so the error and
// exit events that follow never drop an output event either.
func (supervisor *Supervisor) outputEvictsUntakenLocked(
	record *processRecord,
	event ProcessEvent,
	taken uint64,
) bool {
	limitEvents := max(supervisor.replayLimitEvents-reservedControlEvents, 1)
	events := len(record.replay) + 1
	bytes := record.replayBytes + len(event.Data)
	for _, retained := range record.replay {
		if events <= limitEvents && bytes <= supervisor.replayLimitBytes {
			return false
		}
		if retained.Sequence > taken {
			return true
		}
		events--
		bytes -= len(retained.Data)
	}
	return false
}

// subscriberHasRoom reports whether the subscriber can queue an event of the
// type. Output leaves the reserved control slots free. Only the subscriber's
// reader changes the queue length concurrently, and only downward.
func subscriberHasRoom(subscriber *eventSubscriber, eventType EventType) bool {
	free := cap(subscriber.events) - len(subscriber.events)
	if eventType == EventStdout || eventType == EventStderr {
		return free > reservedControlEvents
	}
	return free > 0
}

func signalRoomLocked(record *processRecord) {
	close(record.roomChanged)
	record.roomChanged = make(chan struct{})
}

// detachableStream ends with io.EOF once the supervisor stops draining it.
type detachableStream struct {
	io.ReadCloser
	detached atomic.Bool
}

func (stream *detachableStream) Read(buffer []byte) (int, error) {
	count, err := stream.ReadCloser.Read(buffer)
	if err != nil && stream.detached.Load() {
		err = io.EOF
	}
	return count, err
}

// detach closes the read end, which interrupts a blocked Read.
func (stream *detachableStream) detach() {
	stream.detached.Store(true)
	_ = stream.ReadCloser.Close()
}

func (supervisor *Supervisor) terminate(
	record *processRecord,
	reason ExitReason,
	signal ProcessSignal,
) error {
	record.controlMu.Lock()
	defer record.controlMu.Unlock()

	record.mu.Lock()
	if record.terminal {
		record.mu.Unlock()
		return ErrProcessExited
	}
	previousReason := record.terminationReason
	previousSignal := record.terminationSignal
	if reason != "" {
		priority := func(value ExitReason) int {
			switch value {
			case ExitReasonFenced:
				return 5
			case ExitReasonOutputLimit:
				return 4
			case ExitReasonDeadline:
				return 3
			case ExitReasonCanceled:
				return 2
			default:
				return 0
			}
		}
		if priority(reason) >= priority(previousReason) {
			record.terminationReason = reason
			record.terminationSignal = signal
		}
	}
	record.mu.Unlock()

	if err := record.running.SignalGroup(signal); err != nil {
		record.mu.Lock()
		if !record.terminal {
			record.terminationReason = previousReason
			record.terminationSignal = previousSignal
		}
		record.mu.Unlock()
		return err
	}
	return nil
}

func (supervisor *Supervisor) publish(record *processRecord, event ProcessEvent) {
	record.mu.Lock()
	supervisor.publishLocked(record, event)
	record.mu.Unlock()
}

func (supervisor *Supervisor) publishLocked(record *processRecord, event ProcessEvent) {
	record.nextSequence++
	event.Sequence = record.nextSequence
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	event = cloneProcessEvent(event)
	record.replay = append(record.replay, event)
	record.replayBytes += len(event.Data)
	for len(record.replay) > supervisor.replayLimitEvents ||
		record.replayBytes > supervisor.replayLimitBytes {
		record.replayBytes -= len(record.replay[0].Data)
		record.replay = record.replay[1:]
	}
	for _, subscriber := range record.subscribers {
		if !subscriberHasRoom(subscriber, event.Type) {
			supervisor.finishSubscriber(record, subscriber, ErrOutputBackpressure)
			continue
		}
		subscriber.events <- cloneProcessEvent(event)
		subscriber.queued = event.Sequence
	}
	if event.Type == EventExit {
		for _, subscriber := range record.subscribers {
			supervisor.finishSubscriber(record, subscriber, nil)
		}
	}
}

func cloneProcessEvent(event ProcessEvent) ProcessEvent {
	event.Data = append([]byte(nil), event.Data...)
	return event
}

func (supervisor *Supervisor) finishSubscriber(
	record *processRecord,
	subscriber *eventSubscriber,
	err error,
) {
	if subscriber.finished {
		return
	}
	subscriber.finished = true
	if _, live := record.subscribers[subscriber.id]; live {
		delete(record.subscribers, subscriber.id)
		if len(record.subscribers) == 0 {
			record.unattendedSince = time.Now()
		}
		signalRoomLocked(record)
	}
	close(subscriber.events)
	if err != nil {
		subscriber.done <- err
	}
	close(subscriber.done)
}
