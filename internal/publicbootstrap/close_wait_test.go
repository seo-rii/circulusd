package publicbootstrap_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/publicbootstrap"
)

// slowCloseBody blocks Read until it is closed, and Close until release: a
// request that is still unwinding after its cancellation.
type slowCloseBody struct {
	reading, closed, release chan struct{}
}

func (body *slowCloseBody) Read([]byte) (int, error) {
	select {
	case body.reading <- struct{}{}:
	default:
	}
	<-body.closed
	return 0, context.Canceled
}

func (body *slowCloseBody) Close() error {
	<-body.release
	select {
	case <-body.closed:
	default:
		close(body.closed)
	}
	return nil
}

// Review 2026-12-02, P-15: Close cancelled active requests but returned before
// they had finished, so a caller closing its sources right after Close, as
// documented, closed them under running requests.
func TestCloseWaitsForActiveRequests(t *testing.T) {
	f := newFixture(t)
	graph, err := publicbootstrap.New(context.Background(), f.config)
	if err != nil {
		t.Fatal(err)
	}
	body := &slowCloseBody{reading: make(chan struct{}, 1), closed: make(chan struct{}), release: make(chan struct{})}
	request := httptest.NewRequest(http.MethodPost, "/v1/sessions/"+f.state.sessionID+"/turns", nil)
	request.Body = body
	request.Header.Set("Authorization", "Bearer "+f.token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "ordered-input")
	served := make(chan struct{})
	go func() { defer close(served); graph.ServeHTTP(httptest.NewRecorder(), request) }()
	select {
	case <-body.reading:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not reach the body")
	}
	closed := make(chan struct{})
	go func() { defer close(closed); graph.Close() }()
	select {
	case <-closed:
		t.Fatal("Close returned while a request was still running")
	case <-time.After(100 * time.Millisecond):
	}
	close(body.release)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the request finished")
	}
	select {
	case <-served:
	default:
		t.Fatal("Close returned before the request")
	}
	if response := post(graph, f.state.sessionID, f.token); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("closed graph served %d", response.Code)
	}
	graph.Close()
}
