package mcpgateway

import (
	"context"
	"encoding/json"
	"reflect"
)

// nativeMaximumServerRequestDenials bounds the audited denials that one
// exchange can make the shared native aggregate commit. Past it the exchange
// is abandoned without a reply, so its call cannot be reported as completed.
const nativeMaximumServerRequestDenials = 16

const nativeServerRequestLimitReason = "server request limit exceeded"

// serverRequestHandler returns the per-exchange callback. Valid pings are
// answered without state; every other server request counts toward the limit.
func (provider *nativeHTTPProvider) serverRequestHandler(expected nativeWireInvocation) func(context.Context, mcpRPCMessage) ([]byte, error) {
	denials := 0
	return func(ctx context.Context, request mcpRPCMessage) ([]byte, error) {
		if !nativeValidPing(request) {
			denials++
			if denials > nativeMaximumServerRequestDenials {
				if err := provider.auditServerRequest(ctx, expected, request, nativeServerRequestLimitReason); err != nil {
					return nil, err
				}
				return nil, ErrProtocolMismatch
			}
		}
		return provider.serverResponse(ctx, expected, request)
	}
}

func nativeValidPing(request mcpRPCMessage) bool {
	if request.Method != "ping" {
		return false
	}
	if len(request.Params) == 0 {
		return true
	}
	var params map[string]json.RawMessage
	return json.Unmarshal(request.Params, &params) == nil && params != nil && len(params) == 0
}

// Every denial, including those received before initialize completes, is bound
// to the exact persisted invocation and audited before its error is sent.
func (provider *nativeHTTPProvider) serverResponse(ctx context.Context, expected nativeWireInvocation, request mcpRPCMessage) ([]byte, error) {
	response := mcpRPCMessage{JSONRPC: "2.0", ID: request.ID}
	if nativeValidPing(request) {
		response.Result = json.RawMessage(`{}`)
		return json.Marshal(response)
	}
	if err := provider.auditServerRequest(ctx, expected, request, "server-initiated method is not allowed"); err != nil {
		return nil, err
	}
	code, message := jsonRPCMethodNotFound, "Method not found"
	if request.Method == "ping" {
		code, message = jsonRPCInvalidParams, "Invalid params"
	}
	response.Error, _ = json.Marshal(map[string]any{"code": code, "message": message})
	return json.Marshal(response)
}

func (provider *nativeHTTPProvider) auditServerRequest(ctx context.Context, expected nativeWireInvocation, request mcpRPCMessage, reason string) error {
	envelope, err := nativeStateOperation(ctx, provider.factory.repository, func(state *nativeRepositoryState) (AuditEnvelope, error) {
		row, found := state.WireInvocations[nativeWireKey(provider.id, expected.Scope.InvocationID, expected.Attempt)]
		if !found || !reflect.DeepEqual(row, expected) || row.CancellationClaimed || !provider.factory.currentGrant(state, row.Scope, row.RequestDigest, "mcp.tools.call", false) {
			return AuditEnvelope{}, ErrStaleAuthority
		}
		return state.Repository.AppendAudit(ctx, AuditEvent{TenantID: row.Scope.TenantID, UserID: row.Scope.UserID, SessionID: row.Scope.SessionID, TurnID: row.Scope.TurnID, InvocationID: row.Scope.InvocationID, ServerID: row.Server.ServerID,
			Method: normalizedServerRequestAuditMethod(request.Method), Decision: "denied", Reason: reason})
	})
	if err != nil {
		return err
	}
	return provider.factory.validator.deliverAuditEnvelope(ctx, envelope)
}
