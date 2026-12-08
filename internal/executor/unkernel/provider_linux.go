//go:build linux

// Package unkernel hosts the AArch64 WebAssembly Linux emulator and admits a
// sandbox only after authenticating the guest sandboxd over its private socket.
package unkernel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hancomac/circulusd/internal/executor"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
)

// ControlSession identifies the exact sandboxd instance that completed the
// one-time handshake. It is leased for the duration of Execute's callback.
type ControlSession struct {
	Client            *sandboxrpc.Client
	CacheKey          executor.CacheKey
	SandboxID         identity.ID
	Generation        uint64
	EnvironmentDigest string
}

// Provider owns one operator-approved execution profile. It never starts a
// host process on behalf of a guest command.
type Provider struct {
	mu         sync.Mutex
	config     Config
	handles    *executor.HandleIssuer
	byKey      map[executor.CacheKey]*slot
	byID       map[uint64]*slot
	generation uint64
	capacity   chan struct{}
	start      func(context.Context, Config, identity.ID, uint64, executor.SandboxSpec, io.Reader) (*instance, error)
	probe      func(context.Context, Config) error
	faults     executor.FaultInjector
}

type slot struct {
	id                uint64
	key               executor.CacheKey
	fence             executor.LaunchFence
	authority         executor.LaunchAuthority
	replaceProjection bool // a newer authority requires fresh bytes before this slot is reusable
	starting          *launchAttempt
	record            *record
}

type launchAttempt struct {
	done  chan struct{}
	err   error
	retry bool
}

type record struct {
	handle         executor.SandboxHandle
	spec           executor.SandboxSpec
	state          executor.LifecycleState
	instance       *instance
	done           <-chan struct{}
	operations     context.Context
	cancel         context.CancelFunc
	idle, lifetime *time.Timer
	cleanMu        sync.Mutex
	cleaned        bool
	exporting      bool
	active         int
	idleAt         time.Time
}

const maxTrackedKeys = 4096

var errCapacity = fmt.Errorf("%w: unkernel provider capacity exhausted", executor.ErrUnavailable)

func NewProvider(config Config) (*Provider, error) {
	if err := config.validate(); err != nil {
		return nil, err
	}
	if config.MaxSandboxes == 0 {
		config.MaxSandboxes = 4
	}
	return &Provider{
		capacity: make(chan struct{}, config.MaxSandboxes),
		config:   config, handles: executor.NewHandleIssuer(),
		byKey: make(map[executor.CacheKey]*slot), byID: make(map[uint64]*slot),
		start: launch, probe: probe,
	}, nil
}

func (p *Provider) Capabilities(ctx context.Context, mode executor.DeploymentMode) (executor.Capability, error) {
	capability := executor.Capability{Backend: executor.BackendUnkernel}
	if p == nil || ctx == nil {
		return capability, executor.ErrInvalidSpec
	}
	if err := ctx.Err(); err != nil {
		return capability, err
	}
	if mode != executor.DeploymentDevelopment && mode != executor.DeploymentProduction {
		capability.UnavailableReason = "unknown deployment mode"
		return capability, nil
	}
	if err := p.probe(ctx, p.config); err != nil {
		if ctx.Err() != nil {
			return capability, ctx.Err()
		}
		capability.UnavailableReason = err.Error()
		return capability, nil
	}
	capability.Available = true
	return capability, nil
}

func (p *Provider) EnsureSandbox(ctx context.Context, req executor.EnsureRequest) (executor.EnsureResult, error) {
	return p.ensure(ctx, req, nil)
}

// EnsureWorkspace creates a fresh guest seeded with a trusted bounded tar projection.
// The source must be a dedicated private local regular file or an in-memory
// bytes.Buffer, bytes.Reader or strings.Reader. A previously live guest may
// already contain different workspace contents.
func (p *Provider) EnsureWorkspace(ctx context.Context, req executor.EnsureRequest, archive io.Reader) (executor.EnsureResult, error) {
	if p == nil || ctx == nil {
		return executor.EnsureResult{}, executor.ErrInvalidSpec
	}
	if err := validateArchiveSource(archive); err != nil {
		return executor.EnsureResult{}, err
	}
	return p.ensure(ctx, req, archive)
}

func (p *Provider) ensure(ctx context.Context, req executor.EnsureRequest, archive io.Reader) (executor.EnsureResult, error) {
	var result executor.EnsureResult
	if p == nil || ctx == nil {
		return result, executor.ErrInvalidSpec
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if req.Spec.Backend != executor.BackendUnkernel {
		return result, executor.ErrBackendMismatch
	}
	key, err := req.Spec.CanonicalCacheKey()
	if err != nil {
		return result, err
	}
	if err = p.config.admits(req.Spec); err != nil {
		return result, err
	}
	if req.Mode != executor.DeploymentDevelopment && req.Mode != executor.DeploymentProduction {
		return result, executor.ErrUnavailable
	}
	for {
		p.mu.Lock()
		s := p.byKey[key]
		if s == nil {
			if len(p.byID) >= maxTrackedKeys || len(p.capacity) >= cap(p.capacity) {
				p.mu.Unlock()
				return result, errCapacity
			}
			fence, err := executor.NewLaunchFence(req.Spec.LaunchAuthority)
			if err != nil {
				p.mu.Unlock()
				return result, err
			}
			s = &slot{id: uint64(len(p.byID)) + 1, key: key, fence: fence, authority: req.Spec.LaunchAuthority}
			p.byKey[key] = s
			p.byID[s.id] = s
		}
		fence, err := s.fence.Admit(req.Spec.LaunchAuthority)
		if err != nil {
			p.mu.Unlock()
			return result, err
		}
		if fence.Generation() != s.fence.Generation() {
			s.authority = req.Spec.LaunchAuthority
			s.fence = fence
			if archive != nil {
				s.replaceProjection = true
			}
			if r := s.record; r != nil {
				if s.replaceProjection {
					// Revoke old operations and their guest processes before a new
					// projection or authority can publish anything for this slot.
					p.beginStop(r)
				} else {
					r.spec.LaunchAuthority = s.authority
					r.cancel()
					r.operations, r.cancel = context.WithCancel(context.Background())
				}
			}
		}
		if s.replaceProjection && archive == nil {
			p.mu.Unlock()
			return result, fmt.Errorf("%w: a fresh workspace projection is required", executor.ErrInvalidSpec)
		}
		if s.starting != nil {
			attempt := s.starting
			p.mu.Unlock()
			select {
			case <-ctx.Done():
				return result, ctx.Err()
			case <-attempt.done:
				if attempt.err != nil && !attempt.retry {
					return result, attempt.err
				}
			}
			continue
		}
		if r := s.record; r != nil && r.state != executor.LifecycleDestroyed {
			if s.replaceProjection {
				p.mu.Unlock()
				err := p.DestroyAuthorized(ctx, r.handle, req.Spec.LaunchAuthority)
				if err != nil && !errors.Is(err, executor.ErrStaleHandle) {
					return result, err
				}
				continue
			}
			stateErr := p.ready(r)
			if stateErr == nil && archive != nil {
				stateErr = fmt.Errorf("%w: an existing guest already owns this workspace projection", executor.ErrInvalidSpec)
			}
			if stateErr == nil {
				p.armIdle(r)
				result = executor.EnsureResult{Handle: r.handle, CacheKey: key, Reused: true}
			}
			p.mu.Unlock()
			return result, stateErr
		}
		if p.generation >= 1<<53-1 {
			p.mu.Unlock()
			return result, errors.New("unkernel: sandbox generation space exhausted")
		}
		p.generation++
		handle, err := p.handles.Issue(s.id, p.generation)
		if err != nil {
			p.mu.Unlock()
			return result, err
		}
		select {
		case p.capacity <- struct{}{}:
		default:
			p.mu.Unlock()
			return result, errCapacity
		}
		attempt := &launchAttempt{done: make(chan struct{})}
		s.starting = attempt
		p.mu.Unlock()

		launchedAt := time.Now()
		deadline := launchedAt.Add(time.Duration(req.Spec.MaximumLifetimeSeconds) * time.Second)
		launchCtx, cancelLaunch := context.WithDeadline(ctx, deadline)
		var vm *instance
		id, err := identity.New(identity.Sandbox)
		if err == nil && p.faults != nil {
			err = p.faults.Inject(ctx, executor.FaultEnsure, executor.FaultMetadata{Backend: executor.BackendUnkernel, CacheKey: key})
		}
		if err == nil {
			vm, err = p.start(launchCtx, p.config, id, handle.Generation(), req.Spec, archive)
		}
		err = errors.Join(err, launchCtx.Err())
		cancelLaunch()
		if vm != nil {
			select {
			case <-vm.done:
				err = errors.Join(err, errors.New("unkernel: guest exited before admission"))
			default:
			}
		}

		p.mu.Lock()
		// A fresh projection is supplied by this exact authority. Never publish
		// its bytes on behalf of a newer authority that fenced the launch.
		if (archive != nil || s.replaceProjection) && !s.fence.Authorizes(req.Spec.LaunchAuthority) {
			err = errors.Join(err, executor.ErrStaleAuthority)
		}
		if err != nil {
			p.mu.Unlock()
			if vm != nil {
				err = errors.Join(err, vm.dispose())
			}
			<-p.capacity
			p.mu.Lock()
		} else {
			spec := req.Spec
			spec.LaunchAuthority = s.authority
			operations, cancel := context.WithCancel(context.Background())
			r := &record{handle: handle, spec: spec, instance: vm, done: vm.done, state: executor.LifecycleReady, operations: operations, cancel: cancel}
			s.record = r
			s.replaceProjection = false
			r.lifetime = time.AfterFunc(time.Until(deadline), func() { _ = p.Stop(context.Background(), handle) })
			p.armIdle(r)
			go p.monitor(r)
			if !s.fence.Authorizes(req.Spec.LaunchAuthority) {
				err = executor.ErrStaleAuthority
			} else {
				result = executor.EnsureResult{Handle: handle, CacheKey: key}
			}
		}
		attempt.err = err
		attempt.retry = ctx.Err() != nil || errors.Is(err, executor.ErrStaleAuthority)
		close(attempt.done)
		s.starting = nil
		p.mu.Unlock()
		return result, err
	}
}

// armIdle must run with p.mu held. Expiry races with new work recheck the
// deadline under the lock before initiating termination.
func (p *Provider) armIdle(r *record) {
	if r.active != 0 || r.state != executor.LifecycleReady {
		return
	}
	d := time.Duration(r.spec.IdleTimeoutSeconds) * time.Second
	r.idleAt = time.Now().Add(d)
	if r.idle != nil {
		r.idle.Reset(d)
		return
	}
	r.idle = time.AfterFunc(d, func() {
		p.mu.Lock()
		if r.state == executor.LifecycleReady && r.active == 0 && !time.Now().Before(r.idleAt) {
			p.beginStop(r)
		}
		p.mu.Unlock()
	})
}

func (p *Provider) monitor(r *record) {
	<-r.done
	p.mu.Lock()
	p.stopped(r)
	p.mu.Unlock()
	_ = p.release(r)
}

// Stop and spontaneous exit release every host resource. A lightweight
// generation fence remains available for stale-handle and replay checks.
func (p *Provider) release(r *record) error {
	r.cleanMu.Lock()
	defer r.cleanMu.Unlock()
	if r.cleaned {
		return nil
	}
	if err := r.instance.cleanup(); err != nil {
		return err
	}
	p.mu.Lock()
	r.cleaned = true
	r.instance = nil
	r.idle = nil
	r.lifetime = nil
	if !r.exporting {
		<-p.capacity
	}
	p.mu.Unlock()
	return nil
}

func (p *Provider) stopped(r *record) {
	if r.state != executor.LifecycleDestroyed {
		r.state = executor.LifecycleStopped
	}
	r.cancel()
	if r.idle != nil {
		r.idle.Stop()
	}
	if r.lifetime != nil {
		r.lifetime.Stop()
	}
}

func (p *Provider) ready(r *record) error {
	select {
	case <-r.done:
		p.stopped(r)
	default:
	}
	switch r.state {
	case executor.LifecycleReady:
		return nil
	case executor.LifecycleDraining:
		return executor.ErrSandboxDraining
	default:
		return executor.ErrSandboxStopped
	}
}

func (p *Provider) lookup(handle executor.SandboxHandle) (*slot, *record, error) {
	id, generation, err := p.handles.Resolve(handle)
	if err != nil {
		return nil, nil, err
	}
	s := p.byID[id]
	if s == nil || s.record == nil {
		return nil, nil, executor.ErrUnknownHandle
	}
	if s.record.handle.Generation() != generation {
		return nil, nil, executor.ErrStaleHandle
	}
	return s, s.record, nil
}

func (p *Provider) Execute(ctx context.Context, handle executor.SandboxHandle, authority executor.LaunchAuthority, operation func(context.Context, *ControlSession) error) error {
	if p == nil || ctx == nil || operation == nil {
		return errors.New("unkernel: missing control operation")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	s, r, err := p.lookup(handle)
	if err == nil && !s.fence.Authorizes(authority) {
		err = executor.ErrStaleAuthority
	}
	if err == nil {
		err = p.ready(r)
	}
	if err != nil {
		p.mu.Unlock()
		return err
	}
	r.active++
	if r.idle != nil {
		r.idle.Stop()
	}
	operationContext, cancel := context.WithCancel(ctx)
	unregister := context.AfterFunc(r.operations, cancel)
	session := r.instance.session
	session.CacheKey = s.key
	p.mu.Unlock()
	defer cancel()
	defer unregister()
	operationErr := operation(operationContext, &session)
	p.mu.Lock()
	defer p.mu.Unlock()
	r.active--
	p.armIdle(r)
	if !s.fence.Authorizes(authority) {
		err = executor.ErrStaleAuthority
	} else {
		err = p.ready(r)
	}
	return errors.Join(operationErr, ctx.Err(), err)
}

func (p *Provider) beginStop(r *record) {
	if r.state != executor.LifecycleReady && r.state != executor.LifecycleDraining {
		return
	}
	r.state = executor.LifecycleDraining
	r.cancel()
	r.instance.kill()
}

func (p *Provider) Stop(ctx context.Context, handle executor.SandboxHandle) error {
	return p.stop(ctx, handle, nil)
}

func (p *Provider) stop(ctx context.Context, handle executor.SandboxHandle, authority *executor.LaunchAuthority) error {
	if p == nil || ctx == nil {
		return executor.ErrInvalidSpec
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	s, r, err := p.lookup(handle)
	if err == nil && authority != nil && !s.fence.Authorizes(*authority) {
		err = executor.ErrStaleAuthority
	}
	if err != nil {
		p.mu.Unlock()
		return err
	}
	p.beginStop(r)
	p.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-r.done:
	}
	p.mu.Lock()
	p.stopped(r)
	p.mu.Unlock()
	return p.release(r)
}

func (p *Provider) Destroy(ctx context.Context, handle executor.SandboxHandle) error {
	return p.destroy(ctx, handle, nil)
}

// DestroyAuthorized releases the guest owned by this exact session authority.
// Admission and the transition to draining share the fence lock, so an older
// session cannot stop a ready VM that a newer authority already reused.
func (p *Provider) DestroyAuthorized(ctx context.Context, handle executor.SandboxHandle, authority executor.LaunchAuthority) error {
	return p.destroy(ctx, handle, &authority)
}

func (p *Provider) destroy(ctx context.Context, handle executor.SandboxHandle, authority *executor.LaunchAuthority) error {
	if err := p.stop(ctx, handle, authority); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s, r, err := p.lookup(handle)
	if err == nil && authority != nil && !s.fence.Authorizes(*authority) {
		err = executor.ErrStaleAuthority
	}
	if err != nil {
		return err
	}
	if r.state != executor.LifecycleDestroyed {
		r.state = executor.LifecycleDestroyed
	}
	return nil
}

func (p *Provider) Health(ctx context.Context, handle executor.SandboxHandle) (executor.SandboxHealth, error) {
	if p == nil || ctx == nil {
		return executor.SandboxHealth{}, executor.ErrInvalidSpec
	}
	if err := ctx.Err(); err != nil {
		return executor.SandboxHealth{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	_, r, err := p.lookup(handle)
	if err != nil {
		return executor.SandboxHealth{}, err
	}
	ready := p.ready(r) == nil
	return executor.SandboxHealth{Handle: handle, State: r.state, Healthy: ready, AcceptingWork: ready}, nil
}

func (p *Provider) Snapshot(ctx context.Context) ([]executor.SandboxSnapshot, error) {
	if p == nil || ctx == nil {
		return nil, executor.ErrInvalidSpec
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var result []executor.SandboxSnapshot
	for _, s := range p.byKey {
		if r := s.record; r != nil {
			_ = p.ready(r)
			result = append(result, executor.SandboxSnapshot{Handle: r.handle, State: r.state, CacheKey: s.key, Spec: r.spec})
		}
	}
	slices.SortFunc(result, func(a, b executor.SandboxSnapshot) int {
		return strings.Compare(a.CacheKey.String(), b.CacheKey.String())
	})
	return result, nil
}

func (c Config) admits(spec executor.SandboxSpec) error {
	if spec.EnvironmentDigest != c.EnvironmentDigest || spec.ResourceDigest != c.ResourceDigest || spec.NetworkDigest != c.NetworkDigest || spec.EffectivePolicyDigest != c.EffectivePolicyDigest ||
		spec.SandboxProtocolVersion != 1 || spec.Projection != executor.ProjectionMaterializedManifest || spec.SecretExposure != executor.SecretProxyOnly {
		return fmt.Errorf("%w: unkernel launch does not match configured profile", executor.ErrInvalidSpec)
	}
	return nil
}

// FinalizeWorkspace ends admission, asks the trusted launcher to quiesce the
// guest, and writes its final bounded tar. The caller must discard the output
// on error. The sink must be an empty bytes.Buffer or an empty private local
// regular file. The sink and source of a transfer are exclusively caller-owned
// for its duration; sockets, pipes and other unbounded streams are rejected.
func (p *Provider) FinalizeWorkspace(ctx context.Context, handle executor.SandboxHandle, authority executor.LaunchAuthority, writer io.Writer) error {
	if p == nil || ctx == nil {
		return executor.ErrInvalidSpec
	}
	if err := validateArchiveSink(writer); err != nil {
		return err
	}
	return p.finalize(ctx, handle, authority, writer)
}

func (p *Provider) finalize(ctx context.Context, handle executor.SandboxHandle, authority executor.LaunchAuthority, writer io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	p.mu.Lock()
	s, r, err := p.lookup(handle)
	if err == nil && !s.fence.Authorizes(authority) {
		err = executor.ErrStaleAuthority
	}
	if err == nil {
		err = p.ready(r)
	}
	if err == nil && (r.active != 0 || r.spec.WorkspaceAccess != executor.WorkspaceReadWrite) {
		err = errors.New("unkernel: workspace must be writable and control operations must be settled")
	}
	if err != nil {
		p.mu.Unlock()
		return err
	}
	r.state = executor.LifecycleDraining
	r.cancel()
	r.idle.Stop()
	// Keep the disk/VM reservation until the staged archive is fully consumed.
	// Unlinking it on process exit leaves its bytes charged to our open fd.
	r.exporting = true
	defer func() {
		p.mu.Lock()
		r.exporting = false
		if r.cleaned {
			<-p.capacity
		}
		p.mu.Unlock()
	}()
	vm := r.instance
	output, err := os.Open(filepath.Join(vm.directory, "output.tar"))
	if err == nil {
		err = vm.signalExport()
	}
	p.mu.Unlock()
	if output != nil {
		defer output.Close()
	}
	if err != nil {
		vm.kill()
		return err
	}
	select {
	case <-ctx.Done():
		vm.kill()
		return ctx.Err()
	case <-r.done:
	}
	if vm.exitErr != nil || vm.messages.invalid || !vm.messages.exported || len(vm.messages.partial) != 0 {
		return errors.New("unkernel: launcher failed to finalize workspace")
	}
	stat, err := output.Stat()
	if err != nil {
		return err
	}
	if stat.Size() <= 0 || stat.Size() > maxArchiveBytes {
		return errors.New("unkernel: invalid workspace export size")
	}
	n, err := io.Copy(writer, archiveReader{ctx, io.LimitReader(output, stat.Size())})
	if err != nil {
		return err
	}
	if n != stat.Size() {
		return io.ErrUnexpectedEOF
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if s.record != r || r.state == executor.LifecycleDestroyed {
		return executor.ErrStaleHandle
	}
	if !s.fence.Authorizes(authority) {
		return executor.ErrStaleAuthority
	}
	return ctx.Err()
}

var _ executor.Provider = (*Provider)(nil)
