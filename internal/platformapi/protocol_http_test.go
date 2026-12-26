package platformapi_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Review 2026-12-02, P-14: an Accept list that names text/event-stream among
// other types was refused with 406, although it accepts the event stream.
func TestAuthoritativeHTTPSSEAcceptsAListThatNamesTheEventStream(t *testing.T) {
	for name, accepts := range map[string][]string{
		"list with wildcard": {"text/event-stream, */*"},
		"parameter":          {"text/event-stream; charset=utf-8"},
		"quality":            {"application/json;q=0.9, text/event-stream;q=0.5"},
		"case":               {"Text/Event-Stream"},
		"quoted semicolon":   {"text/event-stream; note=\"a;q=0\";Q=0.5"},
		"quoted comma":       {"text/event-stream; note=\"a,b\";q=0.001"},
		"escaped quote":      {"text/event-stream; note=\"x\\\",y\";q=1.000"},
		"valid after quoted": {"application/json; note=\"x,y\", text/event-stream;q=1."},
		"two fields":         {"application/json", "text/event-stream"},
		"duplicate":          {"text/event-stream", "text/event-stream"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reader := &authoritativeHTTPReader{page: emptyStateEventPage()}
			events := newAuthoritativeHTTPEventService(t, reader)
			handler := newAuthoritativeHTTPHandler(t, legacyHTTPService(t), events, &requestAuthenticator{principal: stateEventPrincipal})
			request := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+stateEventSessionID+"/events", nil)
			for _, value := range accepts {
				request.Header.Add("Accept", value)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/event-stream" {
				t.Fatalf("GET events = %d/%s", response.Code, response.Body)
			}
		})
	}
}

// Review 2026-12-02, P-14: a JSON body declared in another charset was
// accepted as JSON and then failed as a generic 400.
func TestTurnBodyInAnotherCharsetIsAnUnsupportedMediaType(t *testing.T) {
	for contentType, status := range map[string]int{
		"application/json; charset=utf-16": http.StatusUnsupportedMediaType,
		"application/json; charset=latin1": http.StatusUnsupportedMediaType,
		"application/json; charset=UTF-8":  http.StatusAccepted,
		"application/json; charset=utf-8":  http.StatusAccepted,
	} {
		t.Run(contentType, func(t *testing.T) {
			service, events, candidate, _ := admissionFixture(t, nil)
			handler := admissionHTTP(t, service, events, &requestAuthenticator{principal: stateEventPrincipal})
			request := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+apiSessionID+"/turns", strings.NewReader(`{"messages":[{"role":"user","content":"hello"}]}`))
			request.Header.Set("Content-Type", contentType)
			request.Header.Set("Idempotency-Key", "complete-input-key")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != status {
				t.Fatalf("POST turns = %d/%s, want %d", response.Code, response.Body, status)
			}
			if status == http.StatusUnsupportedMediaType && (!strings.Contains(response.Body.String(), `"reason":"UNSUPPORTED_MEDIA_TYPE"`) || len(candidate.admissions) != 0) {
				t.Fatalf("POST turns = %s, admissions %d", response.Body, len(candidate.admissions))
			}
		})
	}
}

// Review 2026-12-02, P-14: a 401 did not name the authentication scheme.
func TestUnauthenticatedResponseNamesTheBearerScheme(t *testing.T) {
	service, events, _, _ := admissionFixture(t, nil)
	handler := admissionHTTP(t, service, events, &requestAuthenticator{err: errors.New("no credential")})
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		var response *httptest.ResponseRecorder
		if method == http.MethodPost {
			response = postAdmission(handler, `{"messages":[{"role":"user","content":"hello"}]}`)
		} else {
			request := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+apiSessionID+"/events", nil)
			request.Header.Set("Accept", "text/event-stream")
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, request)
		}
		if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("%s = %d, WWW-Authenticate %q", method, response.Code, response.Header().Get("WWW-Authenticate"))
		}
	}
	// Other errors carry no challenge.
	handler = admissionHTTP(t, service, events, &requestAuthenticator{principal: stateEventPrincipal})
	request := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+apiSessionID+"/events", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotAcceptable || response.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("406 = %d, WWW-Authenticate %q", response.Code, response.Header().Get("WWW-Authenticate"))
	}
}
