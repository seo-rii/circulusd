package stateappclient

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/canonical"
)

func TestUndecodableRequestRejectionIsNotAnAuthenticationFailure(t *testing.T) {
	rootKey := bytes.Repeat([]byte{0x44}, 32)
	invalidArgument := canonical.Map{"ok": false, "error": canonical.Map{
		"code": "INVALID_ARGUMENT", "message": "The RPC request is invalid.",
	}}
	tests := []struct {
		name string
		// The ingress signs and returns signedID when it cannot read the request
		// ID; envelopeID is the ID inside the body.
		signedID, envelopeID string
		status               int
		payload              canonical.Map
		wantUndecodable      bool
	}{
		{name: "fallback rejection", signedID: "invalid-request", envelopeID: "invalid-request", status: http.StatusBadRequest, payload: invalidArgument, wantUndecodable: true},
		{name: "fallback signature over another request ID", signedID: "invalid-request", envelopeID: validID("req", 1), status: http.StatusBadRequest, payload: invalidArgument},
		{name: "fallback rejection with success status", signedID: "invalid-request", envelopeID: "invalid-request", status: http.StatusOK, payload: invalidArgument},
		{name: "fallback rejection with another code", signedID: "invalid-request", envelopeID: "invalid-request", status: http.StatusBadRequest, payload: canonical.Map{"ok": false, "error": canonical.Map{
			"code": "PERMISSION_DENIED", "message": "The operation is not permitted.",
		}}},
		{name: "fallback success", signedID: "invalid-request", envelopeID: "invalid-request", status: http.StatusBadRequest, payload: canonical.Map{"ok": true, "result": canonical.Map{}}},
		{name: "another request ID", signedID: validID("req", 2), envelopeID: validID("req", 2), status: http.StatusBadRequest, payload: invalidArgument},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			endpoint := startLoopbackHTTPServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				requestBody := mustReadRequest(t, request)
				body := mustEncode(t, baseEnvelope(test.envelopeID, test.payload))
				writeWireResponse(writer, wireResponse{
					status: test.status, contentType: testIngressContentType, keyID: testKeyID,
					signature: responseMAC(rootKey, testKeyID, test.signedID, requestBody, test.status, testIngressContentType, body),
					body:      body,
				})
			}))
			client := newTestClient(t, endpoint, rootKey, func() (string, error) { return validID("req", 1), nil }, time.Second)
			_, err := client.ReadSessionEvents(context.Background(), validRequest(1))
			if !test.wantUndecodable {
				if !errors.Is(err, ErrUnauthenticatedResponse) || errors.Is(err, ErrRequestNotDecoded) {
					t.Fatalf("ReadSessionEvents() error = %v, want ErrUnauthenticatedResponse", err)
				}
				return
			}
			var remote *RemoteError
			if !errors.Is(err, ErrRequestNotDecoded) || errors.Is(err, ErrUnauthenticatedResponse) || !errors.Is(err, ErrRemote) ||
				!errors.As(err, &remote) || remote.Code != "INVALID_ARGUMENT" || remote.Status != http.StatusBadRequest ||
				remote.Message != "The RPC request is invalid." {
				t.Fatalf("ReadSessionEvents() error = %#v, want ErrRequestNotDecoded with INVALID_ARGUMENT", err)
			}
		})
	}
}
