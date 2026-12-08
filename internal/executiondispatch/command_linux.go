//go:build linux

package executiondispatch

import (
	"strings"
	"unicode/utf8"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/sandboxd"
)

// Command is the executor.run effect payload. Its stdin is closed. The command
// name is resolved by the guest's pinned command manifest.
type Command struct {
	Executable       string
	Arguments        []string
	WorkingDirectory string
	TimeoutMs        uint64
	OutputLimitBytes uint64
}

func (Command) String() string   { return "execution-command<redacted>" }
func (Command) GoString() string { return "execution-command<redacted>" }

// CommandDigests binds the exact command both to the Session effect digest
// format and to the independent start claim. Occurrence metadata is part of
// the Session effect identity.
func CommandDigests(dispatch broker.DispatchPermit, command Command) (request, start broker.Digest, err error) {
	if _, err = sandboxd.ParseCommandName(command.Executable); err != nil {
		return
	}
	if _, err = sandboxd.ParseWorkspacePath(command.WorkingDirectory); err != nil {
		return
	}
	if command.TimeoutMs == 0 || command.TimeoutMs > 86_400_000 || command.OutputLimitBytes == 0 || command.OutputLimitBytes > 64<<20 ||
		!canonical.IsNormalizedText(command.Executable) || !canonical.IsNormalizedText(command.WorkingDirectory) || len(command.Arguments) > 4096 {
		err = ErrBinding
		return
	}
	args := make(canonical.Array, len(command.Arguments))
	total := 0
	for i, arg := range command.Arguments {
		if len(arg) > 1<<20-total || !utf8.ValidString(arg) || strings.IndexByte(arg, 0) >= 0 || !canonical.IsNormalizedText(arg) {
			err = ErrBinding
			return
		}
		total += len(arg)
		args[i] = arg
	}
	body := canonical.Map{"executable": command.Executable, "arguments": args, "workingDirectory": command.WorkingDirectory, "timeoutMs": command.TimeoutMs, "outputLimitBytes": command.OutputLimitBytes}
	effect := canonical.Map{"service": string(dispatch.Service), "operation": dispatch.Operation, "replayPolicy": string(dispatch.ReplayPolicy), "payload": body}
	if parent := parentOperation(dispatch); parent != "" {
		effect["parentOperationId"] = parent
		effect["ordinal"] = dispatch.Ordinal
	}
	request, err = digest("circulusd.session.effect-request", effect)
	if err != nil {
		return
	}
	start, err = digest("circulusd.unkernel.dispatch-command", canonical.Map{"requestDigest": canonical.Bytes(request[:]), "routeDigest": canonical.Bytes(dispatch.ProviderRouteDigest[:])})
	return
}

func parentOperation(d broker.DispatchPermit) string {
	if d.ParentOperationID.String() != "" {
		return d.ParentOperationID.String()
	}
	return d.ParentOperation
}

func opaque(s string) *v1.OpaqueId { return &v1.OpaqueId{Value: []byte(s)} }
func sha256Value(d []byte) *v1.Digest {
	return &v1.Digest{Algorithm: v1.DigestAlgorithm_DIGEST_ALGORITHM_SHA256, Value: d}
}

func wirePermit(d broker.DispatchPermit) *v1.DispatchPermit {
	replay := map[broker.ReplayPolicy]v1.ReplayPolicy{
		broker.ReplaySafe: v1.ReplayPolicy_REPLAY_POLICY_SAFE, broker.ReplayNever: v1.ReplayPolicy_REPLAY_POLICY_NEVER,
		broker.ReplayIdempotencyKey: v1.ReplayPolicy_REPLAY_POLICY_IDEMPOTENCY_KEY, broker.ReplayConfirm: v1.ReplayPolicy_REPLAY_POLICY_CONFIRM,
	}
	p := &v1.DispatchPermit{Value: []byte(d.Opaque), TenantId: opaque(d.TenantID.String()), UserId: opaque(d.UserID.String()), SessionId: opaque(d.SessionID.String()),
		TurnId: opaque(d.TurnID.String()), EffectId: opaque(d.EffectID.String()), InvocationId: opaque(d.InvocationID.String()), RequestDigest: sha256Value(d.RequestDigest[:]),
		Service: v1.EffectService_EFFECT_SERVICE_EXECUTOR, Operation: d.Operation, ReplayPolicy: replay[d.ReplayPolicy], Ordinal: d.Ordinal,
		DispatchAttempt: d.DispatchAttempt, TurnLeaseGeneration: d.Generations.TurnLease, PlacementGeneration: d.Generations.Placement, SandboxGeneration: d.Generations.Sandbox,
		AuthorizationGeneration: d.Generations.Authorization, DeadlineUnixMs: uint64(d.Deadline.UnixMilli()),
	}
	if parent := parentOperation(d); parent != "" {
		p.ParentOperationId = opaque(parent)
	}
	return p
}
