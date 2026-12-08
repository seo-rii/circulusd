//go:build linux

package executiondispatch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/dependency"
	"github.com/hancomac/circulusd/internal/effectledger"
	"github.com/hancomac/circulusd/internal/executor"
	"github.com/hancomac/circulusd/internal/executor/unkernel"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sessionplan"
	"google.golang.org/protobuf/proto"
)

// WorkspaceAuthority must recover the immutable command from authenticated
// state, verify the current projected revision and lease, and return the
// Workspace-issued protection permit. Complete publishes the tool result and
// any workspace changes under that same projection fence. Its result reference
// identifies the durable tool output. The broker ledger stores neither command
// arguments, opaque permits nor raw process output.
type WorkspaceAuthority interface {
	dependency.ProductionProbe
	Resolve(context.Context, Binding) (Command, *v1.WorkspaceProtectionPermit, error)
	Complete(context.Context, Binding, *v1.ProcessHandle, Output) (identity.ID, error)
}

type Binding struct {
	Plan      sessionplan.SessionBinding
	Dispatch  broker.DispatchPermit // Opaque is always redacted.
	SandboxID identity.ID
}

type Starter struct {
	session   *Session
	handle    executor.SandboxHandle
	workspace WorkspaceAuthority
	ledger    *effectledger.NativeLedger
}

var _ broker.DispatchStarter = (*Starter)(nil)

func NewStarter(guest Guest, authority dependency.Verified[WorkspaceAuthority], observations dependency.Verified[*effectledger.NativeLedger]) (*Starter, error) {
	session := guest.session
	handle := guest.handle
	if session == nil || session.provider == nil || handle.IsZero() || guest.id.Kind() != identity.Sandbox {
		return nil, ErrBinding
	}
	workspace, _, err := authority.Open()
	if err != nil {
		return nil, err
	}
	ledger, _, err := observations.Open()
	if err != nil {
		return nil, err
	}
	if workspace == nil || ledger == nil || ledger.Service() != broker.ServiceExecutor || ledger.RouteDigest() != session.route || ledger.Limits().MaximumPayloadBytes < len(broker.Digest{}) {
		return nil, ErrBinding
	}
	return &Starter{session: session, handle: handle, workspace: workspace, ledger: ledger}, nil
}

func (s *Starter) RouteDigest() broker.Digest {
	if s == nil || s.session == nil {
		return broker.Digest{}
	}
	return s.session.route
}

func (s *Starter) matches(d broker.DispatchPermit) bool {
	if s == nil || s.session == nil {
		return false
	}
	bind := s.session.plan.SessionBinding()
	return d.Durable && d.Service == broker.ServiceExecutor && d.Operation == "executor.run" && d.ProviderRouteDigest == s.RouteDigest() &&
		d.TenantID == bind.TenantID && d.SessionID == bind.SessionID && d.WorkspaceID == bind.WorkspaceID && d.UserID == bind.UserID &&
		d.Generations.Authorization == bind.AuthorizationGeneration && d.Generations.Sandbox == s.handle.Generation()
}

// Prepare persists only a content digest and the ledger's redacted dispatch
// binding. A later start must resolve the identical command from the authority.
func (s *Starter) Prepare(ctx context.Context, d broker.DispatchPermit, command Command) (broker.Digest, error) {
	if ctx == nil || !s.matches(d) {
		return broker.Digest{}, ErrBinding
	}
	request, start, err := CommandDigests(d, command)
	if err != nil {
		return broker.Digest{}, err
	}
	if request != d.RequestDigest {
		return broker.Digest{}, ErrBinding
	}
	err = s.ledger.Prepare(ctx, effectledger.Command{Dispatch: d, CommandDigest: start, Payload: request[:]})
	return start, err
}

func (s *Starter) Start(ctx context.Context, claim broker.ClaimedDispatchStart) error {
	start, ok := claim.Open()
	if ctx == nil || !ok || !s.matches(start.Dispatch) || !start.Durable || start.Opaque == "" || start.EventSequence == 0 {
		return ErrBinding
	}
	ctx, cancelStart := context.WithTimeout(ctx, maximumStartTime)
	defer cancelStart()
	claimed, err := s.ledger.ClaimStart(ctx, claim)
	if err != nil {
		return err
	}
	command, opened := claimed.Open()
	observation, observed := claimed.Observation()
	if !opened || !observed {
		return ErrBinding
	}
	d := start.Dispatch
	redacted := d
	redacted.Opaque = ""
	redacted.Deadline = redacted.Deadline.UTC().Round(0)
	stored := command.Dispatch
	stored.Deadline = stored.Deadline.UTC().Round(0)
	// Only failures before the first provider send can be called definite.
	failure := effectledger.TerminalFailed
	record := func(terminal effectledger.Terminal) error {
		bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, err := s.ledger.RecordTerminal(bounded, observation, terminal)
		return err
	}
	if redacted != stored || command.CommandDigest != start.CommandDigest || !bytes.Equal(command.Payload, d.RequestDigest[:]) {
		return errors.Join(ErrBinding, record(effectledger.Terminal{Status: failure}))
	}
	binding := Binding{Plan: s.session.plan.SessionBinding(), Dispatch: redacted}
	var process *v1.ProcessHandle
	var output Output
	err = s.session.provider.Execute(ctx, s.handle, s.session.plan.SandboxSpec().LaunchAuthority, func(opCtx context.Context, guest *unkernel.ControlSession) error {
		if guest.CacheKey != s.session.plan.CacheKey() || guest.Generation != d.Generations.Sandbox || guest.EnvironmentDigest != binding.Plan.EnvironmentDigest {
			return ErrBinding
		}
		binding.SandboxID = guest.SandboxID
		cmd, protection, err := s.workspace.Resolve(opCtx, binding)
		if err != nil {
			return err
		}
		cmd.Arguments = append([]string(nil), cmd.Arguments...)
		request, actual, err := CommandDigests(d, cmd)
		if err != nil {
			return err
		}
		if actual != start.CommandDigest || request != d.RequestDigest || protection == nil {
			return ErrBinding
		}
		protection = proto.Clone(protection).(*v1.WorkspaceProtectionPermit)
		access := v1.WorkspaceAccessMode_WORKSPACE_ACCESS_MODE_READ_ONLY
		if s.session.plan.SandboxSpec().WorkspaceAccess == executor.WorkspaceReadWrite {
			access = v1.WorkspaceAccessMode_WORKSPACE_ACCESS_MODE_READ_WRITE
		}
		if !bytes.Equal(protection.GetWorkspaceId().GetValue(), []byte(d.WorkspaceID.String())) || protection.GetAccessMode() != access {
			return ErrBinding
		}
		// sandboxd validates all dispatch/protection fields and their expiry while
		// authorizing this private channel. No synthetic permit is issued here.
		env, err := hex.DecodeString(guest.EnvironmentDigest[len("sha256:"):])
		if err != nil {
			return err
		}
		key := sha256.Sum256([]byte("circulusd.unkernel.spawn.v1\x00" + string(start.Opaque)))
		if !time.Now().Before(d.Deadline) {
			return broker.ErrDispatchStartExpired
		}
		if err := fitsStartBudget(opCtx, time.Now(), cmd.TimeoutMs); err != nil {
			return err
		}
		failure = effectledger.TerminalUnknown
		response, err := guest.Client.Spawn(opCtx, &v1.SpawnProcessRequest{
			Meta: &v1.RpcRequestMeta{IdempotencyKey: key[:]}, DispatchPermit: wirePermit(d), WorkspaceProtection: protection,
			Sandbox:      &v1.SandboxHandle{SandboxId: opaque(guest.SandboxID.String()), Generation: guest.Generation, Backend: v1.ExecutionBackend_EXECUTION_BACKEND_UNKERNEL, ExecutionEnvironmentDigest: sha256Value(env)},
			InvocationId: opaque(d.InvocationID.String()), RequestDigest: sha256Value(request[:]), Executable: cmd.Executable, Arguments: cmd.Arguments, WorkingDirectory: cmd.WorkingDirectory,
			TimeoutMs: cmd.TimeoutMs, OutputLimitBytes: cmd.OutputLimitBytes, StdinMode: v1.StdinMode_STDIN_MODE_CLOSED,
		})
		if err != nil {
			return err
		}
		process = response.Process
		accepted, cancel := context.WithTimeout(context.WithoutCancel(opCtx), 5*time.Second)
		err = s.ledger.RecordAccepted(accepted, observation, base64.RawURLEncoding.EncodeToString(process.GetProcessId().GetValue()))
		cancel()
		if err != nil {
			return err
		}
		attachKey := sha256.Sum256(append([]byte("circulusd.unkernel.attach.v1\x00"), key[:]...))
		stream, err := guest.Client.Attach(opCtx, &v1.AttachProcessRequest{Meta: &v1.RpcRequestMeta{IdempotencyKey: attachKey[:]}, Process: process})
		if err != nil {
			return err
		}
		defer stream.Close()
		output, err = readOutput(stream, cmd.OutputLimitBytes)
		return err
	})
	if err != nil {
		if process != nil && output.Exit == nil {
			// Cancellation must recheck the current launch authority even if the
			// original context was cancelled by a newer generation.
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			cancelErr := s.session.provider.Execute(cleanup, s.handle, s.session.plan.SandboxSpec().LaunchAuthority, func(cancelCtx context.Context, guest *unkernel.ControlSession) error {
				if guest.CacheKey != s.session.plan.CacheKey() || guest.SandboxID != binding.SandboxID {
					return ErrBinding
				}
				key := sha256.Sum256(append([]byte("circulusd.unkernel.cancel.v1\x00"), process.GetProcessId().GetValue()...))
				_, err := guest.Client.Cancel(cancelCtx, &v1.CancelProcessRequest{Meta: &v1.RpcRequestMeta{IdempotencyKey: key[:]}, Process: process, Reason: "executor dispatch interrupted"})
				return err
			})
			cancel()
			err = errors.Join(err, cancelErr)
		}
		return errors.Join(err, record(effectledger.Terminal{Status: failure}))
	}
	ref, err := s.workspace.Complete(ctx, binding, process, output)
	if err != nil || ref.Kind() != identity.Artifact {
		return errors.Join(ErrBinding, err, record(effectledger.Terminal{Status: effectledger.TerminalUnknown}))
	}
	return record(effectledger.Terminal{Status: effectledger.TerminalCommitted, ResultRef: ref})
}
