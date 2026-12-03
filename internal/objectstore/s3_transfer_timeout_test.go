package objectstore

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// RequestTimeout bounds every pause, not the whole transfer: an object that
// keeps arriving must not fail because moving it takes longer than one
// RequestTimeout, while a transfer that stops must still fail.
func TestS3StoreTimesOutStalledTransfersNotSlowOnes(t *testing.T) {
	t.Parallel()
	const chunks = 8
	chunk := bytes.Repeat([]byte("s"), 8<<10)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"slow-but-steady"`)
		w.Header().Set("Content-Length", "65536")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		for index := 0; index < chunks; index++ {
			if r.URL.Path == "/existing-bucket/stalled" && index == 1 {
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
				}
				return
			}
			_, _ = w.Write(chunk)
			flusher.Flush()
			time.Sleep(60 * time.Millisecond)
		}
	}))
	defer server.Close()
	options := s3Options(server.URL)
	options.RequestTimeout = 200 * time.Millisecond
	store, err := NewS3Store(options)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	start := time.Now()
	object, err := store.Get(context.Background(), BucketCelldState, "steady")
	if err != nil || len(object.Data) != chunks*len(chunk) {
		t.Fatalf("Get(steady, %s) = %d bytes, %v; want the whole object", time.Since(start), len(object.Data), err)
	}
	if elapsed := time.Since(start); elapsed <= options.RequestTimeout {
		t.Fatalf("steady transfer took %s; the test needs it to outlast RequestTimeout %s", elapsed, options.RequestTimeout)
	}

	start = time.Now()
	if _, err := store.Get(context.Background(), BucketCelldState, "stalled"); err == nil {
		t.Fatal("Get(stalled) succeeded")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Get(stalled) took %s; the idle timeout did not end it", elapsed)
	}
}
