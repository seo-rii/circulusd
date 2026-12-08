//go:build linux

package wasitool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const Failure = 125

// File I/O on a mounted filesystem may sleep inside a kernel call. Check on
// both sides so cancellation stops copying as soon as that call returns.
type cancelableReader struct {
	ctx    context.Context
	source io.Reader
}

func (r cancelableReader) Read(p []byte) (int, error) {
	if err := context.Cause(r.ctx); err != nil {
		return 0, err
	}
	const chunk = 32 << 10
	if len(p) > chunk {
		p = p[:chunk]
	}
	n, err := r.source.Read(p)
	if cause := context.Cause(r.ctx); cause != nil {
		return 0, cause
	}
	return n, err
}

// Both streams spend a single budget. Stop the runtime as soon as it exceeds
// it; never publish a partial workspace result, including on a nonzero exit.
type capture struct {
	mu        sync.Mutex
	remaining int
	cancel    context.CancelCauseFunc
}

func (c *capture) write(buf *bytes.Buffer, p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(p) > c.remaining {
		err := errors.New("WASI output limit exceeded")
		c.cancel(err)
		return 0, err
	}
	c.remaining -= len(p)
	return buf.Write(p)
}

type captureStream struct {
	c   *capture
	buf bytes.Buffer
}

func (w *captureStream) Write(p []byte) (int, error) { return w.c.write(&w.buf, p) }

// Run executes one approved CLI module. Installed mode reads the fixed,
// root-owned image registry. Only operator mode accepts a registry location.
func Run(ctx context.Context, registryPath, toolName, workspace string, installed bool, arguments []string, stdin io.ReadCloser, stdout, stderr io.Writer) (int, error) {
	if installed && (registryPath != InstalledRegistry || workspace != "/workspace") {
		return Failure, errors.New("invalid installed WASI registry or workspace")
	}
	if len(arguments) > 256 {
		return Failure, errors.New("too many WASI arguments")
	}
	total := 0
	for _, arg := range arguments {
		total += len(arg)
		if total > 65536 || !utf8.ValidString(arg) || strings.IndexByte(arg, 0) >= 0 {
			return Failure, errors.New("invalid WASI arguments")
		}
	}
	ctx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	runtimeSpec, t, err := loadRegistry(ctx, registryPath, toolName, installed)
	if err != nil {
		return Failure, err
	}
	runtime, err := pinned(ctx, runtimeSpec, 128<<20, false)
	if err != nil {
		return Failure, fmt.Errorf("pin wasmtime: %w", err)
	}
	defer runtime.Close()
	module, err := pinned(ctx, t.Module, 16<<20, true)
	if err != nil {
		return Failure, fmt.Errorf("pin WASI module: %w", err)
	}
	defer module.Close()
	var root, outDir *os.File
	var input []byte
	if t.InputFile != "" || t.OutputFile != "" {
		root, err = openWorkspace(workspace)
		if err != nil {
			return Failure, err
		}
		defer root.Close()
	}
	if t.OutputFile != "" {
		outDir, err = below(root, filepath.Dir(t.OutputFile), unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return Failure, err
		}
		defer outDir.Close()
	}
	if t.InputFile != "" {
		input, err = workspaceInput(ctx, root, t.InputFile)
		if err != nil {
			return Failure, err
		}
	} else if t.Stdin {
		// This is a one-shot process. Closing a pipe lets a timed-out CLI exit
		// even when the input writer keeps the pipe open indefinitely.
		type readResult struct {
			data []byte
			err  error
		}
		inputDone := make(chan readResult, 1)
		go func() {
			data, readErr := readInput(ctx, stdin)
			inputDone <- readResult{data, readErr}
		}()
		select {
		case r := <-inputDone:
			if r.err != nil {
				return Failure, r.err
			}
			input = r.data
		case <-ctx.Done():
			go stdin.Close() // Some inherited descriptors block in Close while a read is pending.
			return Failure, context.Cause(ctx)
		}
	}
	opts := []string{
		"run", "-C", "cache=n,parallel-compilation=n", "-O", "opt-level=0",
		"-W", "fuel=100000000,max-memory-size=67108864,max-instances=1,max-memories=1,max-tables=1,max-table-elements=10000,threads=n,component-model=n",
		"-S", "inherit-env=n,inherit-network=n,tcp=n,udp=n,allow-ip-name-lookup=n,hostcall-fuel=100000000",
		"/proc/self/fd/4", // Everything after the module operand belongs to the guest.
	}
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", append(opts, arguments...)...)
	cmd.ExtraFiles = []*os.File{runtime, module}
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(input)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = time.Second
	cap := &capture{remaining: maxIO, cancel: cancel}
	out, diag := &captureStream{c: cap}, &captureStream{c: cap}
	cmd.Stdout = out
	cmd.Stderr = diag
	runErr := cmd.Run()
	if cause := context.Cause(ctx); cause != nil {
		return Failure, cause
	}
	if err = deliver(ctx, stderr, &diag.buf); err != nil {
		return Failure, err
	}
	var exitErr *exec.ExitError
	if runErr != nil && !errors.As(runErr, &exitErr) {
		return Failure, runErr
	}
	if outDir == nil {
		if err = deliver(ctx, stdout, &out.buf); err != nil {
			return Failure, err
		}
	} else if runErr == nil {
		if err = publish(ctx, outDir, filepath.Base(t.OutputFile), &out.buf); err != nil {
			return Failure, err
		}
	}
	if exitErr != nil {
		code := exitErr.ExitCode()
		if code < 0 {
			return Failure, runErr
		}
		return code, nil
	}
	return 0, nil
}

// The CLI can be connected to a pipe whose reader never drains it. Finishing
// the one-shot command must remain possible on cancellation or deadline.
func deliver(ctx context.Context, destination io.Writer, data *bytes.Buffer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if data.Len() == 0 {
		return nil
	}
	done := make(chan error, 1)
	go func() {
		_, err := data.WriteTo(destination)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
