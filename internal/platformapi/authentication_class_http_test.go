package platformapi_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/platformapi"
)

// Review 2026-12-02, P-7 (authentication half): every authenticator error was
// answered 401 AUTHENTICATION_REQUIRED, so a valid token without the scope, or
// a credential store outage, told the client its token was invalid.
func TestAuthenticationFailureClassSelectsThePublicResponse(t *testing.T) {
	for name, scenario := range map[string]struct {
		err    error
		status int
		reason string
	}{
		"no credential":   {err: errors.New("private bearer detail"), status: http.StatusUnauthorized, reason: "AUTHENTICATION_REQUIRED"},
		"missing scope":   {err: fmt.Errorf("%w: private scope detail", platformapi.ErrAccessDenied), status: http.StatusForbidden, reason: "ACCESS_DENIED"},
		"source failure":  {err: fmt.Errorf("%w: private store detail", platformapi.ErrRepositoryFailure), status: http.StatusInternalServerError, reason: "INTERNAL_ERROR"},
		"other sentinels": {err: platformapi.ErrSessionNotFound, status: http.StatusUnauthorized, reason: "AUTHENTICATION_REQUIRED"},
	} {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			t.Run(name+"/"+method, func(t *testing.T) {
				authorizations := 0
				service, events, candidate, _ := admissionFixture(t, func(_ context.Context, request platformapi.AuthorizationRequest) (platformapi.AuthorizationPermit, error) {
					authorizations++
					return admissionPermit(request), nil
				})
				handler := admissionHTTP(t, service, events, &requestAuthenticator{err: scenario.err})
				var response *httptest.ResponseRecorder
				if method == http.MethodPost {
					response = postAdmission(handler, `{"messages":[{"role":"user","content":"hello"}]}`)
				} else {
					request := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+apiSessionID+"/events", nil)
					request.Header.Set("Accept", "text/event-stream")
					response = httptest.NewRecorder()
					handler.ServeHTTP(response, request)
				}
				if response.Code != scenario.status || !strings.Contains(response.Body.String(), `"reason":"`+scenario.reason+`"`) ||
					strings.Contains(response.Body.String(), "private") {
					t.Fatalf("%s = %d/%s", method, response.Code, response.Body)
				}
				if authorizations != 0 || len(candidate.admissions) != 0 || len(candidate.reads) != 0 {
					t.Fatalf("refused authentication reached authorization or store: %d/%d/%d", authorizations, len(candidate.admissions), len(candidate.reads))
				}
			})
		}
	}
}

func TestCancelledRequestIsNotAnsweredAsUnauthenticated(t *testing.T) {
	service, events, _, _ := admissionFixture(t, nil)
	handler := admissionHTTP(t, service, events, &requestAuthenticator{err: context.Canceled})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+apiSessionID+"/turns", strings.NewReader(`{"messages":[{"role":"user","content":"hello"}]}`)).WithContext(ctx)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "complete-input-key")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestTimeout || !strings.Contains(response.Body.String(), `"reason":"REQUEST_CANCELED"`) {
		t.Fatalf("cancelled request = %d/%s", response.Code, response.Body)
	}
}
