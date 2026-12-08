//go:build linux

package unkernel

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hancomac/circulusd/internal/executor"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
	"golang.org/x/sys/unix"
)

// Config binds a local offline installation to one trusted environment and
// isolation policy. The launcher checks the four content digests against the
// exact bytes it injects or boots.
type Config struct {
	NodeBinary            string `json:"nodeBinary"`
	LauncherPath          string `json:"launcherPath"`
	RunDir                string `json:"runDir"`
	KernelPath            string `json:"kernelPath"`
	RootfsPath            string `json:"rootfsPath"`
	SandboxdPath          string `json:"sandboxdPath"`
	CommandManifestPath   string `json:"commandManifestPath"`
	KernelDigest          string `json:"kernelDigest"`
	RootfsDigest          string `json:"rootfsDigest"`
	SandboxdDigest        string `json:"sandboxdDigest"`
	CommandManifestDigest string `json:"commandManifestDigest"`
	EnvironmentDigest     string `json:"environmentDigest"`
	ResourceDigest        string `json:"resourceDigest"`
	NetworkDigest         string `json:"networkDigest"`
	EffectivePolicyDigest string `json:"effectivePolicyDigest"`
	MemoryMiB             uint32 `json:"memoryMiB"`
	MaxSandboxes          uint32 `json:"maxSandboxes,omitempty"`
}

const maxArchiveBytes int64 = 64 << 20

func (c Config) validate() error {
	for _, path := range []string{c.NodeBinary, c.LauncherPath, c.RunDir, c.KernelPath, c.RootfsPath, c.SandboxdPath, c.CommandManifestPath} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
			return errors.New("unkernel: paths must be canonical absolute paths")
		}
	}
	for _, digest := range []string{c.KernelDigest, c.RootfsDigest, c.SandboxdDigest, c.CommandManifestDigest, c.EnvironmentDigest, c.ResourceDigest, c.NetworkDigest, c.EffectivePolicyDigest} {
		raw, ok := strings.CutPrefix(digest, "sha256:")
		if !ok || len(raw) != 64 || strings.ToLower(raw) != raw {
			return errors.New("unkernel: expected canonical SHA-256 digest")
		}
		if _, err := hex.DecodeString(raw); err != nil {
			return fmt.Errorf("unkernel: invalid digest: %w", err)
		}
	}
	if c.MaxSandboxes > 64 {
		return errors.New("unkernel: maxSandboxes exceeds 64")
	}
	if c.MemoryMiB < 128 || c.MemoryMiB > 512 {
		return errors.New("unkernel: memoryMiB outside 128..512")
	}
	return nil
}

func (c Config) checkFiles() error {
	for _, path := range []string{c.NodeBinary, c.LauncherPath, c.KernelPath, c.RootfsPath, c.SandboxdPath, c.CommandManifestPath} {
		i, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !i.Mode().IsRegular() {
			return fmt.Errorf("unkernel: expected regular file: %s", path)
		}
	}
	i, err := os.Lstat(c.RunDir)
	if err != nil {
		return err
	}
	if !i.IsDir() || i.Mode().Perm() != 0700 || int(i.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("unkernel: runDir must be a private directory owned by executord")
	}
	return nil
}

func probe(ctx context.Context, c Config) error {
	if err := c.checkFiles(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.NodeBinary, "--experimental-wasm-jspi", c.LauncherPath, "--probe")
	cmd.Env = []string{}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("unkernel: offline launcher probe: %w", err)
	}
	return nil
}

type launchRequest struct {
	SocketPath            string                   `json:"socketPath"`
	SandboxID             string                   `json:"sandboxId"`
	Generation            uint64                   `json:"generation"`
	EnvironmentDigest     string                   `json:"environmentDigest"`
	KernelPath            string                   `json:"kernelPath"`
	KernelDigest          string                   `json:"kernelDigest"`
	RootfsPath            string                   `json:"rootfsPath"`
	RootfsDigest          string                   `json:"rootfsDigest"`
	SandboxdPath          string                   `json:"sandboxdPath"`
	SandboxdDigest        string                   `json:"sandboxdDigest"`
	CommandManifestPath   string                   `json:"commandManifestPath"`
	CommandManifestDigest string                   `json:"commandManifestDigest"`
	MemoryMiB             uint32                   `json:"memoryMiB"`
	WorkspaceArchivePath  string                   `json:"workspaceArchivePath,omitempty"`
	WorkspaceAccess       executor.WorkspaceAccess `json:"workspaceAccess"`
}

type instance struct {
	session      ControlSession
	done         chan struct{} // closed after Wait, exit status and stdout have been collected
	kill         func()
	signalExport func() error
	cleanup      func() error
	directory    string
	exitErr      error
	messages     *launchMessages
}

func (vm *instance) dispose() error {
	vm.kill()
	<-vm.done
	return vm.cleanup()
}

// launchMessages accepts exactly the launcher lifecycle lines, and discards
// malformed or excessive data without buffering it.
type launchMessages struct {
	ready     chan struct{}
	malformed chan struct{}
	exported  bool
	invalid   bool
	partial   []byte
	booted    bool
}

func (m *launchMessages) Write(data []byte) (int, error) {
	n := len(data)
	if m.invalid {
		return n, nil
	}
	defer func() {
		if m.invalid {
			close(m.malformed)
		}
	}()
	for _, b := range data {
		if m.invalid {
			return n, nil
		}
		if b != '\n' {
			if len(m.partial) >= 8 {
				m.invalid = true
				continue
			}
			m.partial = append(m.partial, b)
			continue
		}
		switch string(m.partial) {
		case "READY":
			if m.booted {
				m.invalid = true
			} else {
				m.booted = true
				close(m.ready)
			}
		case "EXPORTED":
			if !m.booted || m.exported {
				m.invalid = true
			} else {
				m.exported = true
			}
		default:
			m.invalid = true
		}
		m.partial = m.partial[:0]
	}
	return n, nil
}

func launch(ctx context.Context, c Config, id identity.ID, generation uint64, spec executor.SandboxSpec, archive io.Reader) (result *instance, returnErr error) {
	if err := c.checkFiles(); err != nil {
		return nil, fmt.Errorf("%w: %w", executor.ErrUnavailable, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp(c.RunDir, "vm-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if returnErr != nil {
			returnErr = errors.Join(returnErr, os.RemoveAll(dir))
		}
	}()
	req := launchRequest{
		SocketPath: filepath.Join(dir, "control.sock"), SandboxID: id.String(), Generation: generation, EnvironmentDigest: spec.EnvironmentDigest,
		KernelPath: c.KernelPath, KernelDigest: c.KernelDigest, RootfsPath: c.RootfsPath, RootfsDigest: c.RootfsDigest,
		SandboxdPath: c.SandboxdPath, SandboxdDigest: c.SandboxdDigest, CommandManifestPath: c.CommandManifestPath, CommandManifestDigest: c.CommandManifestDigest,
		MemoryMiB: c.MemoryMiB, WorkspaceAccess: spec.WorkspaceAccess,
	}
	if len(req.SocketPath) > 107 {
		return nil, errors.New("unkernel: runDir produces an excessively long Unix socket path")
	}
	if archive != nil {
		req.WorkspaceArchivePath = filepath.Join(dir, "input.tar")
		file, err := os.OpenFile(req.WorkspaceArchivePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		n, copyErr := io.Copy(file, archiveReader{ctx, io.LimitReader(archive, maxArchiveBytes+1)})
		if err = errors.Join(copyErr, file.Close()); err != nil {
			return nil, err
		}
		if n == 0 || n > maxArchiveBytes {
			return nil, errors.New("unkernel: invalid workspace input archive size")
		}
	}
	encoded, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	exportFile, err := os.OpenFile(filepath.Join(dir, "output.tar"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	fileOwned := false
	defer func() {
		if !fileOwned {
			_ = exportFile.Close()
		}
	}()
	exportReader, exportWriter, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	readerOwned := false
	defer func() {
		if !readerOwned {
			_ = exportReader.Close()
		}
	}()
	defer exportWriter.Close()
	nonce := make([]byte, 32)
	rand.Read(nonce)
	defer clear(nonce)
	readNonce, writeNonce, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer readNonce.Close()
	_, err = writeNonce.Write(nonce)
	if err = errors.Join(err, writeNonce.Close()); err != nil {
		return nil, err
	}
	messages := &launchMessages{ready: make(chan struct{}), malformed: make(chan struct{})}
	cmd := exec.Command(c.NodeBinary, "--experimental-wasm-jspi", c.LauncherPath)
	cmd.Dir = dir
	cmd.Env = []string{}
	cmd.Stdin = bytes.NewReader(encoded)
	cmd.Stdout = messages
	cmd.WaitDelay = 2 * time.Second
	cmd.ExtraFiles = []*os.File{readNonce, exportWriter}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	var diagnostic limitedDiagnostic
	cmd.Stderr = &diagnostic
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%w: %w", executor.ErrUnavailable, err)
	}
	vm := &instance{directory: dir, messages: messages, done: make(chan struct{}),
		session: ControlSession{SandboxID: id, Generation: generation, EnvironmentDigest: c.EnvironmentDigest},
		kill:    func() { _ = cmd.Process.Kill() }, signalExport: func() error { return cmd.Process.Signal(syscall.SIGUSR1) },
	}
	vm.cleanup = func() error { return errors.Join(vm.session.Client.Close(), os.RemoveAll(dir)) }
	// The launcher receives a pipe, never a writable host file. Bound bytes
	// before they reach disk, including writes before guest readiness.
	fileOwned, readerOwned = true, true
	_ = exportWriter.Close()
	exported := make(chan error, 1)
	go func() {
		err := receiveArchive(exportFile, exportReader)
		if err != nil {
			vm.kill()
		}
		exported <- errors.Join(err, exportFile.Close(), exportReader.Close())
	}()
	go func() {
		waitErr := cmd.Wait()
		// Close inherited stragglers after a process exit while letting the last
		// pipe bytes drain normally.
		timer := time.AfterFunc(2*time.Second, func() { _ = exportReader.Close() })
		vm.exitErr = errors.Join(waitErr, <-exported)
		timer.Stop()
		close(vm.done)
	}()
	defer func() {
		if returnErr != nil {
			returnErr = errors.Join(returnErr, vm.dispose())
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-vm.done:
		return nil, fmt.Errorf("%w: launcher exited before readiness: %s", executor.ErrUnavailable, diagnostic.String())
	case <-messages.malformed:
		return nil, errors.New("unkernel: malformed launcher readiness")
	case <-messages.ready:
	}
	client, err := sandboxrpc.NewClient(sandboxrpc.ClientConfig{SocketPath: req.SocketPath, ServerUID: uint32(os.Geteuid()), SandboxID: []byte(id.String()), SandboxGeneration: generation, OneTimeNonce: nonce})
	if err != nil {
		return nil, err
	}
	vm.session.Client = client
	handshakeCtx, stopHandshake := context.WithCancel(ctx)
	defer stopHandshake()
	go func() {
		select {
		case <-vm.done:
			stopHandshake()
		case <-handshakeCtx.Done():
		}
	}()
	if err = client.Ready(handshakeCtx); err != nil {
		return nil, fmt.Errorf("unkernel: guest sandboxd readiness: %w", err)
	}
	return vm, nil
}

// The bootstrap diagnostic is read only after Wait. It cannot contain guest
// process output, which is delivered exclusively over the sandboxd protocol.
type limitedDiagnostic struct{ buf bytes.Buffer }

func (d *limitedDiagnostic) Write(b []byte) (int, error) {
	if remaining := 1024 - d.buf.Len(); remaining > 0 {
		_, _ = d.buf.Write(b[:min(len(b), remaining)])
	}
	return len(b), nil
}
func (d *limitedDiagnostic) String() string { return strings.TrimSpace(d.buf.String()) }

// LimitReader alone would silently truncate an oversized export. Reading one
// additional byte detects overflow without writing it to the private staging file.
func receiveArchive(file io.Writer, pipe io.Reader) error {
	n, err := io.Copy(file, io.LimitReader(pipe, maxArchiveBytes))
	if err != nil || n < maxArchiveBytes {
		return err
	}
	var extra [1]byte
	if _, err = io.ReadFull(pipe, extra[:]); err != io.EOF {
		if err == nil {
			return errors.New("unkernel: workspace export exceeds 64 MiB")
		}
		return err
	}
	return nil
}

// Bounded archive transfer accepts only service-owned local staging files or
// concrete memory readers/writers. A general io.Reader or io.Writer can block
// past the deadline and retain a VM reservation forever.
func validateArchiveSource(input io.Reader) error {
	var size int64
	switch v := input.(type) {
	case *bytes.Reader:
		if v != nil {
			size = int64(v.Len())
		}
	case *bytes.Buffer:
		if v != nil {
			size = int64(v.Len())
		}
	case *strings.Reader:
		if v != nil {
			size = int64(v.Len())
		}
	case *os.File:
		var err error
		size, err = stagedFileSize(v, false)
		if err != nil {
			return err
		}
	default:
		return errors.New("unkernel: workspace source must be a private staged file or in-memory archive")
	}
	if size <= 0 || size > maxArchiveBytes {
		return errors.New("unkernel: invalid workspace input archive size")
	}
	return nil
}

func validateArchiveSink(output io.Writer) error {
	switch v := output.(type) {
	case *bytes.Buffer:
		if v != nil && v.Len() == 0 {
			return nil
		}
	case *os.File:
		_, err := stagedFileSize(v, true)
		return err
	}
	return errors.New("unkernel: workspace sink must be an empty private staged file or bytes.Buffer")
}

func stagedFileSize(file *os.File, writing bool) (int64, error) {
	if file == nil {
		return 0, errors.New("unkernel: missing workspace staging file")
	}
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	stat := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || int(stat.Uid) != os.Geteuid() || stat.Nlink > 1 {
		return 0, errors.New("unkernel: workspace staging file must be private and owned by executord")
	}
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if err != nil {
		return 0, err
	}
	if flags&unix.O_PATH != 0 || (writing && flags&unix.O_ACCMODE == unix.O_RDONLY) || (!writing && flags&unix.O_ACCMODE == unix.O_WRONLY) {
		return 0, errors.New("unkernel: workspace staging file has incompatible access mode")
	}
	offset, err := file.Seek(0, io.SeekCurrent)
	if err != nil {
		return 0, err
	}
	if writing && (offset != 0 || info.Size() != 0) {
		return 0, errors.New("unkernel: workspace output staging file must be empty")
	}
	return info.Size() - offset, nil
}

type archiveReader struct {
	ctx   context.Context
	input io.Reader
}

func (r archiveReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.input.Read(data)
}
