package objectstore

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Rejected credentials are a configuration fault, not an outage: they must
// not be reported as ErrUnavailable, which callers treat as transient.
func TestS3StoreReportsRejectedCredentialsAsAccessDenied(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(status)
			fmt.Fprint(w, "<Error><Code>AccessDenied</Code><Message>secret-must-never-appear</Message></Error>")
		}))
		store, err := NewS3Store(s3Options(server.URL))
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		ctx := context.Background()
		_, getErr := store.Get(ctx, BucketCelldState, "object")
		_, putErr := store.PutIfAbsent(ctx, BucketCelldState, "object", []byte("value"))
		deleteErr := store.DeleteIfMatch(ctx, BucketCelldState, "object", ETag(`"current"`))
		_ = store.Close()
		server.Close()
		for name, err := range map[string]error{"Get": getErr, "PutIfAbsent": putErr, "DeleteIfMatch": deleteErr} {
			if !errors.Is(err, ErrAccessDenied) || errors.Is(err, ErrUnavailable) {
				t.Fatalf("%s with HTTP %d error = %v, want ErrAccessDenied only", name, status, err)
			}
		}
	}
}
