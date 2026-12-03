package stateappclient

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/canonical"
)

func TestSessionBrokerMatchesTypeScriptGolden(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join("..", "..", "packages", "protocol-types", "fixtures", "state-app-broker-ingress-v1alpha1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		goldenFixture
		Request struct {
			BrokerScope
			Operation    string `json:"operation"`
			RequestID    string `json:"requestId"`
			SentAtUnixMS int64  `json:"sentAtUnixMs"`
		} `json:"request"`
	}
	if err = json.Unmarshal(contents, &fixture); err != nil {
		t.Fatal(err)
	}
	key, err := hex.DecodeString(fixture.RootKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	response, err := hex.DecodeString(fixture.ResponseCBORHex)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := startLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := mustReadRequest(t, r)
		if r.Method != fixture.Method || r.URL.RequestURI() != fixture.Path || r.Header.Get("Content-Type") != fixture.ContentType || r.Header.Get(testKeyHeader) != fixture.KeyID || r.Header.Get(testSignatureHeader) != fixture.RequestMACHex || hex.EncodeToString(body) != fixture.RequestCBORHex {
			t.Error("broker request differs from independent TypeScript golden")
		}
		writeWireResponse(w, wireResponse{status: fixture.ResponseStatus, contentType: fixture.ContentType, keyID: fixture.KeyID, signature: fixture.ResponseMACHex, body: response})
	}))
	client, err := newWithSources(Config{Endpoint: endpoint, KeyID: "read-independent", RootKey: bytes.Repeat([]byte{0x27}, 32), BrokerKeyID: fixture.KeyID, BrokerRootKey: key, Timeout: time.Second}, clientSources{clock: func() time.Time { return time.UnixMilli(fixture.Request.SentAtUnixMS) }, newRequestID: func() (string, error) { return fixture.Request.RequestID, nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	clear(key)
	result, err := client.ExecuteSessionBroker(context.Background(), BrokerRequest{Scope: fixture.Request.BrokerScope, Operation: fixture.Request.Operation, Body: canonical.Map{}})
	if err != nil {
		t.Fatal(err)
	}
	m, ok := result.(canonical.Map)
	if !ok || m["active"] != false || m["sessionId"] != fixture.Request.SessionID {
		t.Fatal("invalid inactive Session view")
	}
}

func TestSessionBrokerSignedTransportAndInvalidUnion(t *testing.T) {
	for _, tamper := range []bool{false, true} {
		t.Run(map[bool]string{false: "authenticated", true: "tampered"}[tamper], func(t *testing.T) {
			root := bytes.Repeat([]byte{4}, 32)
			var calls atomic.Int32
			endpoint := startLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body := mustReadRequest(t, r)
				if r.URL.Path != brokerIngressPath || r.Header.Get(keyIDHeader) != "broker" || r.Header.Get("Content-Type") != brokerIngressContentType {
					t.Error("wrong operation role/path")
				}
				value, err := canonical.Decode(body, canonical.DefaultOptions())
				if err != nil {
					t.Fatal(err)
				}
				request := value.(canonical.Map)
				id := request["requestId"].(string)
				if request["operation"] != "read-turn" || request["schemaDigest"] != brokerIngressSchemaDigest {
					t.Error("wrong typed operation")
				}
				response, err := canonical.Encode(canonical.Map{"protocol": hostProtocol, "major": int64(1), "minor": int64(0), "schemaDigest": dispatchStartHostSchemaDigest, "requestId": id,
					"payload": canonical.Map{"ok": true, "result": canonical.Map{"marker": "read"}}}, canonical.DefaultOptions())
				if err != nil {
					t.Fatal(err)
				}
				signature := responseMACFor(root, "broker", id, body, 200, brokerIngressContentType, brokerResponseMACDomain, response)
				if tamper {
					signature = strings.Repeat("0", 64)
				}
				writeWireResponse(w, wireResponse{status: 200, contentType: brokerIngressContentType, keyID: "broker", signature: signature, body: response})
			}))
			client, err := New(Config{Endpoint: endpoint, KeyID: "read", RootKey: bytes.Repeat([]byte{1}, 32), BrokerKeyID: "broker", BrokerRootKey: root, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			scope := BrokerScope{TenantID: validID("tenant", 1), WorkspaceID: validID("ws", 1), SessionID: validID("sess", 1), ActorSubjectID: validID("subject", 1), ExpectedAuthorizationGeneration: 1}
			value, err := client.ExecuteSessionBroker(context.Background(), BrokerRequest{Scope: scope, Operation: "read-turn", Body: canonical.Map{}})
			if tamper {
				if !errors.Is(err, ErrUnauthenticatedResponse) {
					t.Fatalf("got %v", err)
				}
			} else if err != nil || value.(canonical.Map)["marker"] != "read" {
				t.Fatalf("result=%v err=%v", value, err)
			}
			// Within the 9 MiB, depth 72 ingress envelope, beyond the 8 MiB, depth
			// 64 request the Session cell parses.
			var deep canonical.Value = "dispatch"
			for range 66 {
				deep = canonical.Array{deep}
			}
			oversized := canonical.Map{"kind": "dispatch", "operationKey": strings.Repeat("x", 8<<20), "operationDigest": "x"}
			tooDeep := canonical.Map{"kind": deep, "operationKey": "x", "operationDigest": "x"}
			for _, request := range []BrokerRequest{{Scope: scope, Operation: "session.execute", Body: canonical.Map{}}, {Scope: scope, Operation: "read-turn", Body: canonical.Map{"command": true}}, {Scope: scope, Operation: "lookup-operation", Body: canonical.Map{"kind": "dispatch", "operationKey": "x", "operationDigest": int64(1 << 54)}},
				{Scope: scope, Operation: "lookup-operation", Body: tooDeep}, {Scope: scope, Operation: "lookup-operation", Body: oversized}} {
				if _, err := client.ExecuteSessionBroker(context.Background(), request); !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("invalid input got %v", err)
				}
			}
			if calls.Load() != 1 {
				t.Fatal("invalid input reached transport")
			}
		})
	}
}

func TestSessionBrokerDescriptorNamesExactlyTheBodyUnion(t *testing.T) {
	start := strings.Index(brokerIngressDescriptor, "|operations=") + len("|operations=")
	end := strings.Index(brokerIngressDescriptor, "|fields=")
	operations := strings.Split(brokerIngressDescriptor[start:end], ",")
	if len(operations) != len(brokerBodyFields) {
		t.Fatalf("descriptor names %d operations, body table has %d", len(operations), len(brokerBodyFields))
	}
	for _, operation := range operations {
		if _, ok := brokerBodyFields[operation]; !ok {
			t.Fatalf("descriptor operation %s has no body fields", operation)
		}
	}
	// Byte-identical to workers/state-app/src/host/ingress.ts BROKER_BODY_FIELDS.
	for operation, fields := range map[string][]string{
		"renew-lease":    {"turnId", "fence", "operationKey", "nowUnixMs"},
		"request-abort":  {"turnId", "operationKey", "abortReason"},
		"finalize-abort": {"turnId", "operationKey"},
	} {
		if strings.Join(brokerBodyFields[operation], ",") != strings.Join(fields, ",") {
			t.Fatalf("%s fields = %v", operation, brokerBodyFields[operation])
		}
	}
}

func TestSessionBrokerTurnControlRoundTripsOverTheSignedTransport(t *testing.T) {
	root := bytes.Repeat([]byte{4}, 32)
	turn := validID("turn", 1)
	fence := canonical.Map{"turnLeaseGeneration": int64(3), "placementGeneration": int64(4), "sandboxGeneration": int64(5), "authorizationGeneration": int64(1)}
	requests := map[string]canonical.Map{
		"renew-lease":    {"turnId": turn, "fence": fence, "operationKey": "renew-1", "nowUnixMs": int64(1_900_000_000_000)},
		"request-abort":  {"turnId": turn, "operationKey": "abort-1", "abortReason": "user-cancel"},
		"finalize-abort": {"turnId": turn, "operationKey": "finalize-1"},
	}
	var seen atomic.Int32
	endpoint := startLoopbackHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := mustReadRequest(t, r)
		value, err := canonical.Decode(body, canonical.DefaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		request := value.(canonical.Map)
		operation, _ := request["operation"].(string)
		sent, ok := requests[operation]
		if !ok || request["schemaDigest"] != brokerIngressSchemaDigest || r.Header.Get(keyIDHeader) != "broker" || r.URL.Path != brokerIngressPath {
			t.Errorf("unexpected operation %q", operation)
		}
		encodedSent, _ := canonical.Encode(sent, canonical.DefaultOptions())
		encodedBody, _ := canonical.Encode(request["body"], canonical.DefaultOptions())
		if !bytes.Equal(encodedSent, encodedBody) {
			t.Errorf("%s body changed in transit", operation)
		}
		seen.Add(1)
		id := request["requestId"].(string)
		response, err := canonical.Encode(canonical.Map{"protocol": hostProtocol, "major": int64(1), "minor": int64(0), "schemaDigest": dispatchStartHostSchemaDigest, "requestId": id,
			"payload": canonical.Map{"ok": true, "result": canonical.Map{"operation": operation}}}, canonical.DefaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		writeWireResponse(w, wireResponse{status: 200, contentType: brokerIngressContentType, keyID: "broker", signature: responseMACFor(root, "broker", id, body, 200, brokerIngressContentType, brokerResponseMACDomain, response), body: response})
	}))
	client, err := New(Config{Endpoint: endpoint, KeyID: "read", RootKey: bytes.Repeat([]byte{1}, 32), BrokerKeyID: "broker", BrokerRootKey: root, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	scope := BrokerScope{TenantID: validID("tenant", 1), WorkspaceID: validID("ws", 1), SessionID: validID("sess", 1), ActorSubjectID: validID("subject", 1), ExpectedAuthorizationGeneration: 1}
	for operation, body := range requests {
		value, err := client.ExecuteSessionBroker(context.Background(), BrokerRequest{Scope: scope, Operation: operation, Body: body})
		if err != nil || value.(canonical.Map)["operation"] != operation {
			t.Fatalf("%s: result=%v err=%v", operation, value, err)
		}
		// A snapshot-bound body is not a turn-control body.
		if _, err := client.ExecuteSessionBroker(context.Background(), BrokerRequest{Scope: scope, Operation: operation, Body: canonical.Map{"snapshot": canonical.Map{}, "operationKey": "x"}}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s accepted a foreign body: %v", operation, err)
		}
	}
	if seen.Load() != int32(len(requests)) {
		t.Fatalf("transport saw %d requests", seen.Load())
	}
}
