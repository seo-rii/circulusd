package mcpgateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A response body that fails while it is read is a transport failure, not a
// protocol mismatch: the server may have sent nothing wrong.
func TestStreamableHTTPBodyReadFailureIsProviderUnavailable(t *testing.T) {
	for _, test := range []struct {
		name  string
		id    string
		write func(http.ResponseWriter)
	}{
		{"sse-aborted-mid-event", "one", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",")
			w.(http.Flusher).Flush()
		}},
		{"json-truncated", "one", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "200")
			fmt.Fprint(w, `{"jsonrpc":"2.0",`)
			w.(http.Flusher).Flush()
		}},
		{"notification-truncated", "", func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", "200")
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprint(w, "partial")
			w.(http.Flusher).Flush()
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				test.write(w)
				panic(http.ErrAbortHandler)
			}))
			defer server.Close()
			transport, err := NewStreamableHTTPTransport(testMCPHTTPConfig(server.URL))
			if err != nil {
				t.Fatal(err)
			}
			message := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
			if test.id != "" {
				message = fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"tools/call"}`, test.id)
			}
			_, err = transport.Exchange(context.Background(), MCPWireRequest{TargetRef: "registry/test", ConnectionRef: "session-a", MessageJSON: []byte(message)})
			if !errors.Is(err, ErrProviderUnavailable) {
				t.Fatalf("read failure reported as %v", err)
			}
		})
	}
}

// Server faults keep their classification.
func TestStreamableHTTPServerFaultsRemainProtocolMismatch(t *testing.T) {
	config := testMCPHTTPConfig("")
	for _, test := range []struct{ name, body string }{
		{"stream-ends-without-response", "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n"},
		{"over-long-line", "data: " + strings.Repeat("x", config.MaximumResponseBytes+16) + "\n\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, test.body)
			}))
			defer server.Close()
			transport, err := NewStreamableHTTPTransport(testMCPHTTPConfig(server.URL))
			if err != nil {
				t.Fatal(err)
			}
			_, err = transport.Exchange(context.Background(), MCPWireRequest{TargetRef: "registry/test", ConnectionRef: "session-a", MessageJSON: []byte(`{"jsonrpc":"2.0","id":"one","method":"tools/call"}`)})
			if !errors.Is(err, ErrProtocolMismatch) {
				t.Fatalf("server fault reported as %v", err)
			}
		})
	}
}
