package mcpgateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strings"
	"time"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/dependency"
	"github.com/hancomac/circulusd/internal/effectledger"
	"github.com/hancomac/circulusd/internal/identity"
)

const (
	sessionDispatchPayloadVersion int64 = 1
	sessionDispatchResultVersion  int64 = 1
	sessionPiVersion              int64 = 2
	sessionDispatchEnvelopeBytes        = 2048
)

// SessionDispatchStarter adapts one Session-owned single-start claim to one
// MCP provider attempt. The subordinate ledger stores immutable command bytes
// and observations, never the Session bearer or a second retry authority.
type SessionDispatchStarter struct {
	gateway      *Gateway
	ledger       effectledger.Ledger
	routeDigest  broker.Digest
	nativeSource *nativeSessionSource
	piPublisher  dependency.Verified[SessionPiPublisher]
}

type nativeSessionSource struct {
	factory     *NativeFactory
	ledger      *effectledger.NativeLedger
	verified    dependency.Verified[*effectledger.NativeLedger]
	routeDigest broker.Digest
}

// NewReferenceSessionDispatchStarter deliberately names the process-local
// durability status of the currently available subordinate ledger.
func NewReferenceSessionDispatchStarter(
	gateway *Gateway,
	ledger effectledger.Ledger,
	routeDigest broker.Digest,
) (*SessionDispatchStarter, error) {
	return newSessionDispatchStarter(gateway, ledger, routeDigest)
}

// NewProductionSessionDispatchStarter requires the exact sealed native MCP
// graph and a separately qualified concrete native observation ledger. An
// unavailable provider candidate cannot enable actual Session dispatch.
func NewProductionSessionDispatchStarter(gateway *Gateway, verified dependency.Verified[*effectledger.NativeLedger], routeDigest broker.Digest) (*SessionDispatchStarter, error) {
	if gateway == nil || routeDigest == (broker.Digest{}) {
		return nil, ErrInvalidConfiguration
	}
	ledger, descriptor, err := verified.Open()
	if err != nil || ledger == nil {
		return nil, ErrStoreUnavailable
	}
	if ledger.Service() != broker.ServiceMCP || ledger.RouteDigest() != routeDigest {
		return nil, ErrAuthorityMismatch
	}
	factory := gateway.nativeFactory
	if factory == nil || gateway.repository != factory.repository || gateway.authority != factory.authority || gateway.authorizer != factory.authorizer || gateway.audit != factory.audit ||
		!reflect.DeepEqual(descriptor, factory.repository.descriptor) {
		return nil, ErrStoreUnavailable
	}
	groups := append(nativeRepositoryGroups(), dependency.AtomicEffectLifecycle, effectledger.AtomicProviderObservationLedger)
	if _, err := dependency.RequireAtomicDomain(groups, factory.repository.binding, verified); err != nil {
		return nil, ErrStoreUnavailable
	}
	starter, err := newSessionDispatchStarter(gateway, ledger, routeDigest)
	if err != nil {
		return nil, err
	}
	if len(gateway.providers) != len(factory.providers) {
		return nil, ErrStoreUnavailable
	}
	available := false
	for id, provider := range gateway.providers {
		if provider != factory.providers[id] {
			return nil, ErrStoreUnavailable
		}
		if real, ok := provider.(*nativeHTTPProvider); ok && real.factory == factory && real.transport != nil {
			available = true
		}
	}
	if !available {
		return nil, ErrProviderUnavailable
	}
	starter.nativeSource = &nativeSessionSource{factory: factory, ledger: ledger, verified: verified, routeDigest: routeDigest}
	return starter, nil
}

func newSessionDispatchStarter(gateway *Gateway, ledger effectledger.Ledger, routeDigest broker.Digest) (*SessionDispatchStarter, error) {
	if gateway == nil || isNilInterface(ledger) || routeDigest == (broker.Digest{}) {
		return nil, ErrInvalidConfiguration
	}
	limits := ledger.Limits()
	minimumPayloadBytes := int(gateway.bounds.MaxInputBytes) + sessionDispatchEnvelopeBytes
	minimumResultBytes := int(gateway.bounds.MaxOutputBytes+gateway.bounds.MaxExternalCommitIDBytes) + sessionDispatchEnvelopeBytes
	if limits.MaximumPayloadBytes < minimumPayloadBytes || limits.MaximumResultBytes < minimumResultBytes {
		return nil, fmt.Errorf("%w: subordinate ledger limits cannot retain the configured MCP envelopes", ErrInvalidConfiguration)
	}
	return &SessionDispatchStarter{gateway: gateway, ledger: ledger, routeDigest: routeDigest}, nil
}

func (starter *SessionDispatchStarter) RouteDigest() broker.Digest {
	if starter == nil {
		return broker.Digest{}
	}
	return starter.routeDigest
}

// Prepare canonicalizes and copies the complete service payload before it is
// entered in the subordinate ledger. It performs no authorization, credential,
// provider, or gateway-repository operation.
func (starter *SessionDispatchStarter) Prepare(
	ctx context.Context,
	dispatch broker.DispatchPermit,
	runtimeRevision identity.ID,
	call CallRequest,
) (broker.Digest, error) {
	return starter.prepare(ctx, dispatch, runtimeRevision, call, "")
}

func (starter *SessionDispatchStarter) prepare(ctx context.Context, dispatch broker.DispatchPermit, runtimeRevision identity.ID, call CallRequest, piToolCallID string) (broker.Digest, error) {
	if starter == nil || starter.gateway == nil || ctx == nil {
		return broker.Digest{}, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return broker.Digest{}, err
	}
	if runtimeRevision.Kind() != identity.RuntimeRevision || dispatch.Service != broker.ServiceMCP ||
		dispatch.ProviderRouteDigest != starter.routeDigest || dispatch.Operation != call.ToolName {
		return broker.Digest{}, ErrAuthorityMismatch
	}
	input, requestDigest, err := canonicalizeCall(call, starter.gateway.bounds)
	if err != nil {
		return broker.Digest{}, err
	}
	if dispatch.RequestDigest != broker.Digest(requestDigest) {
		return broker.Digest{}, ErrAuthorityMismatch
	}
	payload, commandDigest, err := encodeSessionDispatchPayload(
		runtimeRevision, call.ServerID, call.ToolName, piToolCallID, input, starter.gateway.bounds,
	)
	if err != nil {
		return broker.Digest{}, fmt.Errorf("%w: encode Session MCP command", ErrInvalidRequest)
	}
	if err := starter.ledger.Prepare(ctx, effectledger.Command{
		Dispatch: dispatch, CommandDigest: commandDigest, Payload: payload,
	}); err != nil {
		return broker.Digest{}, err
	}
	return commandDigest, nil
}

func (starter *SessionDispatchStarter) Start(ctx context.Context, claim broker.ClaimedDispatchStart) error {
	if starter == nil || starter.gateway == nil || ctx == nil {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	claimed, err := starter.ledger.ClaimStart(ctx, claim)
	if err != nil {
		return err
	}
	command, opened := claimed.Open()
	observation, observed := claimed.Observation()
	start, claimOpened := claim.Open()
	if !opened || !observed || !claimOpened {
		return ErrDispatchNotDurable
	}
	// The claim is consumed from here on. A rejection before provider I/O is
	// recorded as definitely not sent, so the attempt does not stay in flight;
	// the rejection is still returned to the dispatch consumer.
	rejectBeforeStart := func(cause error) error {
		return errors.Join(cause, starter.recordTerminal(ctx, observation, effectledger.TerminalFailed,
			"MCP dispatch rejected before provider start"))
	}
	payload, err := decodeSessionDispatchPayload(command.Payload, starter.gateway.bounds)
	if err != nil {
		return rejectBeforeStart(err)
	}
	if err := starter.validateClaimedCommand(start, command, payload); err != nil {
		return rejectBeforeStart(err)
	}
	sessionPermit, sessionOpened := deriveSessionProviderPermit(claim)
	if !sessionOpened {
		return rejectBeforeStart(ErrDispatchNotDurable)
	}
	if payload.piToolCallID != "" {
		if _, err := starter.piWriter(); err != nil {
			return rejectBeforeStart(err)
		}
		sessionPermit.piToolCallID = payload.piToolCallID
	}
	if starter.nativeSource != nil {
		sessionPermit.source = starter.nativeSource
	}
	claim = broker.ClaimedDispatchStart{}
	start.Opaque = ""
	start.Dispatch.Opaque = ""
	return starter.startProviderOnce(ctx, start, sessionPermit, observation, payload)
}

type sessionDispatchPayload struct {
	runtimeRevision identity.ID
	serverID        string
	toolName        string
	piToolCallID    string
	inputCanonical  []byte
}

// SessionDispatchResult is the bounded provider terminal observation retained
// by the subordinate ledger. It is not Session settlement authority.
type SessionDispatchResult struct {
	Output           []byte
	ExternalCommitID string
	Pi               *SessionPiMetadata
}

func (SessionDispatchResult) String() string   { return "mcp-session-result<redacted>" }
func (SessionDispatchResult) GoString() string { return "mcp-session-result<redacted>" }

func DecodeSessionDispatchResult(encoded []byte, bounds Bounds) (SessionDispatchResult, error) {
	if len(encoded) == 0 || validateBounds(bounds) != nil {
		return SessionDispatchResult{}, ErrInvalidRequest
	}
	decoded, err := canonical.Decode(encoded, canonical.Options{
		MaxDepth: 4,
		MaxBytes: int(bounds.MaxOutputBytes + bounds.MaxExternalCommitIDBytes + sessionDispatchEnvelopeBytes),
		MaxItems: 16,
	})
	if err != nil {
		return SessionDispatchResult{}, ErrInvalidRequest
	}
	object, ok := decoded.(canonical.Map)
	if !ok {
		return SessionDispatchResult{}, ErrInvalidRequest
	}
	var pi *SessionPiMetadata
	switch object["version"] {
	case sessionDispatchResultVersion:
		if len(object) != 3 {
			return SessionDispatchResult{}, ErrInvalidRequest
		}
	case sessionPiVersion:
		id, _ := object["toolCallId"].(string)
		name, _ := object["toolName"].(string)
		timestamp, present := object["timestamp"].(int64)
		if len(object) != 6 || !validPiCall(id, name, bounds) || !present || timestamp < 0 || timestamp > 1<<53-1 {
			return SessionDispatchResult{}, ErrInvalidRequest
		}
		pi = &SessionPiMetadata{ToolCallID: id, ToolName: name, Timestamp: timestamp}
	default:
		return SessionDispatchResult{}, ErrInvalidRequest
	}
	output, outputOK := object["output"].(canonical.Bytes)
	if !outputOK {
		if raw, bytesOK := object["output"].([]byte); bytesOK {
			output, outputOK = canonical.Bytes(raw), true
		}
	}
	externalCommitID, commitOK := object["externalCommitId"].(string)
	if !outputOK || !commitOK || len(output) == 0 || uint64(len(output)) > bounds.MaxOutputBytes ||
		(externalCommitID != "" && !validBoundedText(externalCommitID, bounds.MaxExternalCommitIDBytes)) {
		return SessionDispatchResult{}, ErrInvalidRequest
	}
	result := SessionDispatchResult{
		Output: append([]byte(nil), output...), ExternalCommitID: externalCommitID, Pi: pi,
	}
	canonicalResult, err := encodeSessionDispatchResult(result, bounds)
	if err != nil || !bytes.Equal(canonicalResult, encoded) {
		return SessionDispatchResult{}, ErrInvalidRequest
	}
	return result, nil
}

func encodeSessionDispatchResult(result SessionDispatchResult, bounds Bounds) ([]byte, error) {
	envelope := canonical.Map{
		"version": sessionDispatchResultVersion, "output": canonical.Bytes(result.Output),
		"externalCommitId": result.ExternalCommitID,
	}
	if pi := result.Pi; pi != nil {
		envelope["version"] = sessionPiVersion
		envelope["toolCallId"], envelope["toolName"], envelope["timestamp"] = pi.ToolCallID, pi.ToolName, pi.Timestamp
	}
	return canonical.Encode(envelope, canonical.Options{
		MaxDepth: 4,
		MaxBytes: int(bounds.MaxOutputBytes + bounds.MaxExternalCommitIDBytes + sessionDispatchEnvelopeBytes),
		MaxItems: 16,
	})
}

func encodeSessionDispatchPayload(
	runtimeRevision identity.ID,
	serverID string,
	toolName string,
	piToolCallID string,
	inputCanonical []byte,
	bounds Bounds,
) ([]byte, broker.Digest, error) {
	options := canonical.Options{
		MaxDepth: bounds.MaxInputDepth + 3,
		MaxBytes: int(bounds.MaxInputBytes) + sessionDispatchEnvelopeBytes,
		MaxItems: canonical.DefaultOptions().MaxItems,
	}
	payload := canonical.Map{
		"version": sessionDispatchPayloadVersion, "runtimeRevision": runtimeRevision.String(),
		"server": serverID, "tool": toolName, "input": canonical.Bytes(inputCanonical),
	}
	if piToolCallID != "" {
		if !validPiCall(piToolCallID, toolName, bounds) {
			return nil, broker.Digest{}, ErrInvalidRequest
		}
		payload["version"], payload["toolCallId"] = sessionPiVersion, piToolCallID
	}
	encoded, err := canonical.Encode(payload, options)
	if err != nil {
		return nil, broker.Digest{}, err
	}
	digestInput, err := canonical.Encode(canonical.Array{
		"circulusd.hash", int64(1), "mcp.session.dispatch", payload["version"], payload,
	}, options)
	if err != nil {
		return nil, broker.Digest{}, err
	}
	return encoded, broker.Digest(sha256.Sum256(digestInput)), nil
}

func decodeSessionDispatchPayload(encoded []byte, bounds Bounds) (sessionDispatchPayload, error) {
	decoded, err := canonical.Decode(encoded, canonical.Options{
		MaxDepth: bounds.MaxInputDepth + 2,
		MaxBytes: int(bounds.MaxInputBytes) + sessionDispatchEnvelopeBytes,
		MaxItems: canonical.DefaultOptions().MaxItems,
	})
	if err != nil {
		return sessionDispatchPayload{}, ErrInvalidRequest
	}
	object, ok := decoded.(canonical.Map)
	if !ok {
		return sessionDispatchPayload{}, ErrInvalidRequest
	}
	var piToolCallID string
	if object["version"] == sessionPiVersion {
		piToolCallID, _ = object["toolCallId"].(string)
		name, _ := object["tool"].(string)
		if len(object) != 6 || !validPiCall(piToolCallID, name, bounds) {
			return sessionDispatchPayload{}, ErrInvalidRequest
		}
	} else if len(object) != 5 || object["version"] != sessionDispatchPayloadVersion {
		return sessionDispatchPayload{}, ErrInvalidRequest
	}
	runtimeText, runtimeOK := object["runtimeRevision"].(string)
	serverID, serverOK := object["server"].(string)
	toolName, toolOK := object["tool"].(string)
	input, inputOK := object["input"].(canonical.Bytes)
	if !inputOK {
		if raw, bytesOK := object["input"].([]byte); bytesOK {
			input, inputOK = canonical.Bytes(raw), true
		}
	}
	runtimeRevision, parseErr := identity.Parse(identity.RuntimeRevision, runtimeText)
	if !runtimeOK || !serverOK || !toolOK || !inputOK || parseErr != nil ||
		!validIdentifier(serverID, bounds.MaxServerIDBytes) || !validIdentifier(toolName, bounds.MaxToolNameBytes) ||
		len(input) == 0 || uint64(len(input)) > bounds.MaxInputBytes {
		return sessionDispatchPayload{}, ErrInvalidRequest
	}
	return sessionDispatchPayload{
		runtimeRevision: runtimeRevision, serverID: serverID, toolName: toolName, piToolCallID: piToolCallID,
		inputCanonical: append([]byte(nil), input...),
	}, nil
}

func (starter *SessionDispatchStarter) validateClaimedCommand(
	start broker.DispatchStartPermit,
	command effectledger.Command,
	payload sessionDispatchPayload,
) error {
	dispatch := start.Dispatch
	dispatchBinding := dispatch
	dispatchBinding.Opaque = ""
	// Durable NativeLedger snapshots preserve the exact deadline instant in
	// UTC, without process-local monotonic clock bits. Compare canonical copies
	// of both complete permits, retaining every other immutable dispatch fact.
	dispatchBinding.Deadline = dispatchBinding.Deadline.UTC().Round(0)
	commandDispatch := command.Dispatch
	commandDispatch.Deadline = commandDispatch.Deadline.UTC().Round(0)
	if start.CommandDigest != command.CommandDigest || commandDispatch != dispatchBinding {
		return ErrAuthorityMismatch
	}
	return starter.validateSessionCommand(command, payload)
}

// The same immutable command must match both a fresh start and any later
// publication of its ledger result.
func (starter *SessionDispatchStarter) validateSessionCommand(command effectledger.Command, payload sessionDispatchPayload) error {
	dispatch := command.Dispatch
	reencoded, digest, err := encodeSessionDispatchPayload(
		payload.runtimeRevision, payload.serverID, payload.toolName, payload.piToolCallID, payload.inputCanonical, starter.gateway.bounds,
	)
	if err != nil || !bytes.Equal(reencoded, command.Payload) || digest != command.CommandDigest {
		return ErrAuthorityMismatch
	}
	if dispatch.Service != broker.ServiceMCP || dispatch.Operation != payload.toolName ||
		dispatch.ProviderRouteDigest != starter.routeDigest || dispatch.DispatchAttempt == 0 ||
		dispatch.DispatchAttempt > math.MaxUint32 || dispatch.TenantID.Kind() != identity.Tenant ||
		dispatch.WorkspaceID.Kind() != identity.Workspace || dispatch.UserID.Kind() != identity.Subject ||
		dispatch.SessionID.Kind() != identity.Session || dispatch.TurnID.Kind() != identity.Turn ||
		dispatch.EffectID.Kind() != identity.Effect || dispatch.InvocationID.Kind() != identity.Invocation ||
		dispatch.RequestDigest == (broker.Digest{}) || dispatch.Generations.TurnLease == 0 ||
		dispatch.Generations.Placement == 0 || dispatch.Generations.Sandbox == 0 ||
		dispatch.Generations.Authorization == 0 {
		return ErrAuthorityMismatch
	}
	requestDigest, err := digestCanonicalCall(payload.serverID, payload.toolName, payload.inputCanonical)
	if err != nil || broker.Digest(requestDigest) != dispatch.RequestDigest {
		return ErrAuthorityMismatch
	}
	return nil
}

func (starter *SessionDispatchStarter) startProviderOnce(
	ctx context.Context,
	start broker.DispatchStartPermit,
	sessionPermit SessionProviderPermit,
	observation effectledger.Observation,
	payload sessionDispatchPayload,
) error {
	dispatch := start.Dispatch
	scope := ValidatedAuthority{
		TenantID: dispatch.TenantID, UserID: dispatch.UserID, SessionID: dispatch.SessionID,
		WorkspaceID: dispatch.WorkspaceID, TurnID: dispatch.TurnID, EffectID: dispatch.EffectID,
		InvocationID: dispatch.InvocationID, RuntimeRevision: payload.runtimeRevision,
		Generations: Generations{
			TurnLease: dispatch.Generations.TurnLease, Placement: dispatch.Generations.Placement,
			Sandbox: dispatch.Generations.Sandbox, Policy: dispatch.Generations.Authorization,
		},
	}
	if !validScope(scope) {
		return ErrAuthorityMismatch
	}
	server, found := starter.gateway.servers[serverKey{tenant: scope.TenantID, user: scope.UserID, server: payload.serverID}]
	if !found {
		return starter.recordPreStartFailure(ctx, observation, ErrServerNotAllowed)
	}
	server, err := resolveServerRegistration(server, scope)
	if err != nil {
		return starter.recordPreStartFailure(ctx, observation, err)
	}
	tool, found := starter.gateway.tools[toolKey{serverKey: serverKey{
		tenant: scope.TenantID, user: scope.UserID, server: payload.serverID,
	}, tool: payload.toolName}]
	if !found || broker.ReplayPolicy(tool.ReplayPolicy) != dispatch.ReplayPolicy {
		return starter.recordPreStartFailure(ctx, observation, ErrToolNotAllowed)
	}
	requestDigest := Digest(dispatch.RequestDigest)
	authorization, err := starter.gateway.authorizer.Authorize(ctx, ToolAuthorizationRequest{
		Scope: scope, ServerID: server.ServerID, ToolName: tool.ToolName,
		RequestDigest: requestDigest, Permission: "mcp.tools.call",
	})
	if err != nil || !validAuthorizationPermit(authorization, scope, server.ServerID, tool.ToolName, requestDigest) {
		if err == nil {
			err = ErrAuthorizationMismatch
		}
		return starter.recordPreStartFailure(ctx, observation, err)
	}
	availability, err := starter.gateway.checkAvailability(ctx, server, tool)
	if err != nil {
		return starter.recordPreStartFailure(ctx, observation, err)
	}
	credential, err := starter.gateway.authorizeCredential(ctx, scope, server)
	if err != nil {
		return starter.recordPreStartFailure(ctx, observation, err)
	}
	if (tool.ReplayPolicy == ReplayIdempotencyKey &&
		(!availability.SupportsInvocationLedger || !availability.SupportsIdempotencyKey)) ||
		!availability.DurableNegotiation {
		return starter.recordPreStartFailure(ctx, observation, ErrProviderUnavailable)
	}
	dispatchPermit := DispatchPermit{
		Proof: OpaqueDispatchPermit(sessionPermit.Proof), Durable: true, Scope: scope,
		InvocationID: scope.InvocationID, RequestDigest: requestDigest, ProviderID: server.ProviderID,
		Attempt: uint32(dispatch.DispatchAttempt), EffectRevision: start.EventSequence,
		Authorization: authorization,
	}
	provider := starter.gateway.providers[server.ProviderID]
	negotiationCommand := NegotiationCommand{
		Scope: scope, Server: descriptorFor(server), ToolName: tool.ToolName,
		InvocationID: scope.InvocationID, RequestDigest: requestDigest, Attempt: uint32(dispatch.DispatchAttempt),
		Authorization: authorization, Credential: credential, Dispatch: dispatchPermit, Session: sessionPermit,
	}
	receipt, err := provider.Negotiate(ctx, negotiationCommand)
	if err != nil || !validSessionNegotiation(receipt, negotiationCommand, availability) {
		if err == nil {
			err = ErrProtocolMismatch
		}
		return starter.recordPreStartFailure(ctx, observation, err)
	}
	providerStart := ProviderStartPermit{
		Proof: OpaqueProviderStartPermit(sessionPermit.Proof), Durable: true, Scope: scope,
		InvocationID: scope.InvocationID, RequestDigest: requestDigest, ProviderID: server.ProviderID,
		Attempt: uint32(dispatch.DispatchAttempt), EffectRevision: start.EventSequence, ClaimGeneration: 1,
		LeaseExpiresAtUnixNano: sessionStartDeadline(ctx, starter.gateway.bounds.CancelTimeout),
		Dispatch:               dispatchPermit, Negotiation: receipt,
	}
	providerCommand := ProviderCommand{
		Scope: scope, Server: descriptorFor(server), ToolName: tool.ToolName,
		InputCanonical: append([]byte(nil), payload.inputCanonical...), InvocationID: scope.InvocationID,
		RequestDigest: requestDigest, ReplayPolicy: tool.ReplayPolicy, Attempt: uint32(dispatch.DispatchAttempt),
		Authorization: authorization, Credential: credential, Dispatch: dispatchPermit,
		Negotiation: receipt, Start: providerStart, Session: sessionPermit,
	}
	if tool.ReplayPolicy == ReplayIdempotencyKey {
		providerCommand.IdempotencyKey = scope.InvocationID.String()
	}
	result, startErr := provider.Start(ctx, providerCommand)
	providerRequestID := strings.TrimSpace(result.ProviderRequestID)
	validProviderID := providerRequestID != "" && providerRequestID == result.ProviderRequestID &&
		validBoundedText(providerRequestID, starter.gateway.bounds.MaxProviderRequestIDBytes)
	if validProviderID {
		factContext, cancelFacts := starter.gateway.cleanupContext(ctx)
		err := starter.ledger.RecordAccepted(factContext, observation, providerRequestID)
		cancelFacts()
		if err != nil {
			unknownErr := starter.recordUnknown(ctx, observation, "provider acceptance was not durable")
			starter.gateway.closeProviderCall(ctx, result.Call)
			return errors.Join(err, unknownErr)
		}
	}
	if startErr != nil || isNilInterface(result.Call) || !validProviderID {
		var classified *ProviderDispatchError
		if errors.As(startErr, &classified) && classified.Classification() == DispatchDefinitelyNotSent && !validProviderID {
			terminalErr := starter.recordTerminal(ctx, observation, effectledger.TerminalFailed, "provider rejected dispatch")
			starter.gateway.closeProviderCall(ctx, result.Call)
			return terminalErr
		}
		unknownErr := starter.recordUnknown(ctx, observation, "provider dispatch outcome is unknown")
		starter.gateway.closeProviderCall(ctx, result.Call)
		if validProviderID {
			return unknownErr
		}
		if unknownErr != nil {
			return errors.Join(ErrProviderUnavailable, unknownErr)
		}
		return ErrProviderUnavailable
	}
	return starter.consumeProviderCall(ctx, observation, result.Call, dispatch, payload.piToolCallID)
}

func (starter *SessionDispatchStarter) consumeProviderCall(
	ctx context.Context,
	observation effectledger.Observation,
	call ProviderCall,
	dispatch broker.DispatchPermit,
	piToolCallID string,
) error {
	defer starter.gateway.closeProviderCall(ctx, call)
	var chunkCount uint32
	var streamBytes uint64
	for {
		// Next honours ctx itself; checking ctx first would discard a
		// terminal result the provider already holds.
		event, err := call.Next(ctx)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return errors.Join(ctxErr, starter.recordUnknown(ctx, observation, "provider stream was interrupted"))
			}
			if errors.Is(err, io.EOF) {
				return starter.recordUnknown(ctx, observation, "provider stream ended before completion")
			}
			return starter.recordUnknown(ctx, observation, "provider stream failed")
		}
		switch event.Kind {
		case ProviderOutputChunk:
			if len(event.Output) != 0 || event.ExternalCommitID != "" ||
				uint64(len(event.Chunk)) > starter.gateway.bounds.MaxChunkBytes ||
				chunkCount >= starter.gateway.bounds.MaxChunks ||
				uint64(len(event.Chunk)) > starter.gateway.bounds.MaxOutputBytes-streamBytes {
				return starter.recordUnknown(ctx, observation, "provider output exceeded the Session MCP boundary")
			}
			chunkCount++
			streamBytes += uint64(len(event.Chunk))
		case ProviderCompleted:
			if len(event.Chunk) != 0 || len(event.Output) == 0 ||
				uint64(len(event.Output)) > starter.gateway.bounds.MaxOutputBytes ||
				(event.ExternalCommitID != "" && !validBoundedText(event.ExternalCommitID, starter.gateway.bounds.MaxExternalCommitIDBytes)) {
				return starter.recordUnknown(ctx, observation, "provider returned an invalid terminal result")
			}
			terminal := SessionDispatchResult{Output: bytes.Clone(event.Output), ExternalCommitID: event.ExternalCommitID}
			if piToolCallID != "" {
				// Capture the gateway's observation time once. Recovery uses
				// this same timestamp, never a new read of the clock.
				terminal.Pi = &SessionPiMetadata{ToolCallID: piToolCallID, ToolName: dispatch.Operation,
					Timestamp: starter.nativeSource.factory.repository.now().UnixMilli()}
			}
			result, encodeErr := encodeSessionDispatchResult(terminal, starter.gateway.bounds)
			if encodeErr != nil {
				return starter.recordUnknown(ctx, observation, "provider terminal result could not be encoded")
			}
			factContext, cancelFacts := starter.gateway.cleanupContext(ctx)
			_, err := starter.ledger.RecordTerminal(factContext, observation, effectledger.Terminal{
				Status: effectledger.TerminalCommitted, Result: result,
			})
			cancelFacts()
			if err == nil && piToolCallID != "" {
				publishCtx, cancelPublish := starter.gateway.cleanupContext(ctx)
				defer cancelPublish()
				return starter.PublishPiResult(publishCtx, broker.LedgerLookup{
					EffectKey: dispatch.EffectKey, TenantID: dispatch.TenantID, WorkspaceID: dispatch.WorkspaceID,
					Service: dispatch.Service, Operation: dispatch.Operation, DispatchAttempt: dispatch.DispatchAttempt,
					ProviderRequestID: dispatch.ProviderRequestID, ProviderRouteDigest: dispatch.ProviderRouteDigest,
				})
			}
			return err
		default:
			return starter.recordUnknown(ctx, observation, "provider returned an invalid event")
		}
	}
}

func (starter *SessionDispatchStarter) recordPreStartFailure(
	ctx context.Context,
	observation effectledger.Observation,
	cause error,
) error {
	if err := starter.recordTerminal(ctx, observation, effectledger.TerminalFailed, "MCP dispatch rejected before provider start"); err != nil {
		return errors.Join(cause, err)
	}
	return nil
}

func (starter *SessionDispatchStarter) recordUnknown(
	ctx context.Context,
	observation effectledger.Observation,
	reason string,
) error {
	return starter.recordTerminal(ctx, observation, effectledger.TerminalUnknown, reason)
}

func (starter *SessionDispatchStarter) recordTerminal(
	ctx context.Context,
	observation effectledger.Observation,
	status effectledger.TerminalStatus,
	reason string,
) error {
	factContext, cancelFacts := starter.gateway.cleanupContext(ctx)
	defer cancelFacts()
	_, err := starter.ledger.RecordTerminal(factContext, observation, effectledger.Terminal{
		Status: status, Result: []byte(reason),
	})
	return err
}

func deriveSessionProviderPermit(claim broker.ClaimedDispatchStart) (SessionProviderPermit, bool) {
	start, opened := claim.Open()
	if !opened {
		return SessionProviderPermit{}, false
	}
	start.Opaque = ""
	start.Dispatch.Opaque = ""
	proof, err := sessionProviderProof(start)
	if err != nil {
		return SessionProviderPermit{}, false
	}
	return SessionProviderPermit{
		Proof: proof, Durable: true, CommandDigest: Digest(start.CommandDigest),
		RouteDigest: Digest(start.Dispatch.ProviderRouteDigest), DispatchAttempt: start.Dispatch.DispatchAttempt,
		start: start, seal: sessionProviderPermitSeal,
	}, true
}

func sessionProviderProof(start broker.DispatchStartPermit) (Digest, error) {
	dispatch := start.Dispatch
	parentText := dispatch.ParentOperation
	if dispatch.ParentOperationID != (identity.ID{}) {
		parentText = dispatch.ParentOperationID.String()
	}
	proofInput := canonical.Array{
		"circulusd.hash", int64(1), "mcp.session.provider-start", int64(1),
		canonical.Map{
			"commandDigest":      canonical.Bytes(start.CommandDigest[:]),
			"startEventSequence": start.EventSequence, "startDurable": start.Durable,
			"dispatch": canonical.Map{
				"tenant": dispatch.TenantID.String(), "workspace": dispatch.WorkspaceID.String(),
				"user": dispatch.UserID.String(), "session": dispatch.SessionID.String(),
				"turn": dispatch.TurnID.String(), "effect": dispatch.EffectID.String(),
				"invocation":    dispatch.InvocationID.String(),
				"requestDigest": canonical.Bytes(dispatch.RequestDigest[:]),
				"service":       string(dispatch.Service), "operation": dispatch.Operation,
				"parentOperation": parentText, "ordinal": dispatch.Ordinal,
				"replayPolicy": string(dispatch.ReplayPolicy),
				"generations": canonical.Map{
					"turnLease": dispatch.Generations.TurnLease, "placement": dispatch.Generations.Placement,
					"sandbox": dispatch.Generations.Sandbox, "authorization": dispatch.Generations.Authorization,
				},
				"attempt":         dispatch.DispatchAttempt,
				"platformRequest": dispatch.ProviderRequestID.String(),
				"routeDigest":     canonical.Bytes(dispatch.ProviderRouteDigest[:]),
				"deadline":        dispatch.Deadline.UTC().Format(time.RFC3339Nano),
				"eventSequence":   dispatch.EventSequence, "durable": dispatch.Durable,
			},
		},
	}
	encoded, err := canonical.Encode(proofInput, canonical.DefaultOptions())
	if err != nil {
		return Digest{}, err
	}
	return Digest(sha256.Sum256(encoded)), nil
}

func validSessionNegotiation(
	receipt StartNegotiationReceipt,
	command NegotiationCommand,
	availability ServerAvailability,
) bool {
	return receipt.Durable && receipt.ConnectionGeneration != 0 && receipt.Scope == command.Scope &&
		receipt.Server == command.Server && receipt.InvocationID == command.InvocationID &&
		receipt.RequestDigest == command.RequestDigest && receipt.Attempt == command.Attempt &&
		receipt.NegotiatedProtocolVersion == command.Server.ProtocolVersion &&
		receipt.Affinity == command.Server.Affinity &&
		receipt.SupportsInvocationLedger == availability.SupportsInvocationLedger &&
		receipt.SupportsIdempotencyKey == availability.SupportsIdempotencyKey
}

func sessionStartDeadline(ctx context.Context, fallback time.Duration) int64 {
	if deadline, ok := ctx.Deadline(); ok {
		return deadline.UnixNano()
	}
	return time.Now().Add(fallback).UnixNano()
}
