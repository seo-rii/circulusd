package mcpgateway

import (
	"context"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/dependency"
	"github.com/hancomac/circulusd/internal/effectledger"
	"github.com/hancomac/circulusd/internal/identity"
)

// SessionPiPublisher persists the exact terminal observation and its Pi body
// under the references assigned by the ledger. It cannot start a provider.
type SessionPiPublisher interface {
	MCPResultBounds() Bounds
	WriteSessionPiResult(context.Context, broker.LedgerLookup, effectledger.Terminal, []byte) error
	dependency.ProductionProbe
}

// WithPiPublisher returns a new starter bound to the qualified publication
// source in the native ledger's atomic domain. Legacy commands are unchanged.
func (starter *SessionDispatchStarter) WithPiPublisher(binding dependency.Verified[SessionPiPublisher]) (*SessionDispatchStarter, error) {
	if starter == nil || starter.nativeSource == nil {
		return nil, ErrInvalidConfiguration
	}
	if _, err := dependency.RequireAtomicDomain([]dependency.AtomicGroup{dependency.AtomicCommandReceipt, dependency.AtomicEffectLifecycle},
		starter.nativeSource.verified, binding); err != nil {
		return nil, ErrStoreUnavailable
	}
	configured := *starter
	configured.piPublisher = binding
	writer, err := configured.piWriter()
	if err != nil {
		return nil, err
	}
	// Reject a model-only store or a narrower publication policy before
	// consuming a provider start. The writer retains its immutable bounds.
	policy, bounds := writer.MCPResultBounds(), starter.gateway.bounds
	if validateBounds(policy) != nil || policy.MaxOutputBytes < min(bounds.MaxOutputBytes, maximumSessionPiResultBytes) ||
		policy.MaxToolNameBytes < min(bounds.MaxToolNameBytes, 256) || policy.MaxExternalCommitIDBytes < bounds.MaxExternalCommitIDBytes {
		return nil, ErrInvalidConfiguration
	}
	return &configured, nil
}

func (starter *SessionDispatchStarter) piWriter() (SessionPiPublisher, error) {
	if starter == nil || starter.nativeSource == nil {
		return nil, ErrInvalidConfiguration
	}
	writer, _, err := starter.piPublisher.Open()
	if err != nil || isNilInterface(writer) {
		return nil, ErrStoreUnavailable
	}
	return writer, nil
}

// PreparePi takes the authenticated Pi tool request payload from the Session.
// It binds the original tool call ID to the exact command consumed by the
// single-start claim. The MCP request uses only the registered name and input.
func (starter *SessionDispatchStarter) PreparePi(ctx context.Context, dispatch broker.DispatchPermit, runtimeRevision identity.ID, serverID string, payload canonical.Map) (broker.Digest, error) {
	if _, err := starter.piWriter(); err != nil {
		return broker.Digest{}, err
	}
	if len(payload) != 3 || payload["protocol"] != "pi-agent-core" || payload["version"] != int64(1) {
		return broker.Digest{}, ErrInvalidRequest
	}
	call, ok := sessionPiRecord(payload["toolCall"], []string{"type", "id", "name", "arguments"}, []string{"thoughtSignature", "namespace"})
	if !ok || call["type"] != "toolCall" {
		return broker.Digest{}, ErrInvalidRequest
	}
	for _, field := range []string{"thoughtSignature", "namespace"} {
		if value, exists := call[field]; exists {
			if _, ok := value.(string); !ok {
				return broker.Digest{}, ErrInvalidRequest
			}
		}
	}
	id, _ := call["id"].(string)
	name, _ := call["name"].(string)
	args, ok := call["arguments"].(canonical.Map)
	if !ok || !validPiCall(id, name, starter.gateway.bounds) {
		return broker.Digest{}, ErrInvalidRequest
	}
	return starter.prepare(ctx, dispatch, runtimeRevision, CallRequest{ServerID: serverID, ToolName: name, Input: args}, id)
}

func validPiCall(id, name string, bounds Bounds) bool {
	return validBoundedText(id, hardMaxProviderRequestIDBytes) && len(name) <= 256 && validIdentifier(name, bounds.MaxToolNameBytes)
}

// PublishPiResult is safe to repeat after an interrupted publication. Inspect
// reads the exact native attempt and confirms its barrier without opening a
// provider or obtaining a second start permit.
func (starter *SessionDispatchStarter) PublishPiResult(ctx context.Context, lookup broker.LedgerLookup) error {
	writer, err := starter.piWriter()
	if err != nil {
		return err
	}
	if ctx == nil || lookup.Service != broker.ServiceMCP || lookup.ProviderRouteDigest != starter.routeDigest {
		return ErrInvalidRequest
	}
	facts, err := starter.nativeSource.ledger.Inspect(ctx, lookup)
	if err != nil {
		return err
	}
	if facts.State != effectledger.StateTerminal || facts.Terminal.Status != effectledger.TerminalCommitted ||
		facts.ExternalProviderRequestID == "" || facts.Terminal.ExternalCommitID.Kind() != identity.Commit ||
		facts.Terminal.ResultRef.Kind() != identity.Artifact {
		return ErrDispatchNotDurable
	}
	bounds := starter.gateway.bounds
	payload, err := decodeSessionDispatchPayload(facts.Command.Payload, bounds)
	if err != nil || payload.piToolCallID == "" || payload.toolName != lookup.Operation {
		return ErrAuthorityMismatch
	}
	if err := starter.validateSessionCommand(facts.Command, payload); err != nil {
		return err
	}
	result, err := DecodeSessionDispatchResult(facts.Terminal.Result, bounds)
	if err != nil || result.Pi == nil || result.Pi.ToolCallID != payload.piToolCallID || result.Pi.ToolName != payload.toolName {
		return ErrAuthorityMismatch
	}
	body, err := result.nativePiBody()
	if err != nil {
		return err
	}
	return writer.WriteSessionPiResult(ctx, lookup, facts.Terminal, body)
}
