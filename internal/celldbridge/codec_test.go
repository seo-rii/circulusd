package celldbridge

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/canonical"
)

func TestStorageDigestFramesTheEncodedPayload(t *testing.T) {
	const domain = "circulusd.native.storage.commit"
	framed := func(payload canonical.Value) (string, error) {
		encoded, err := canonical.Encode(canonical.Array{"circulusd.hash", int64(1), domain, int64(1), payload}, wireOptions(MaximumTransactionBytes))
		if err != nil {
			return "", ErrInvalidRequest
		}
		return fmt.Sprintf("sha256:%x", sha256.Sum256(encoded)), nil
	}
	nested := func(levels int) canonical.Value {
		var value canonical.Value = "leaf"
		for range levels {
			value = canonical.Array{value}
		}
		return value
	}
	frame, err := digestFrame(domain)
	if err != nil {
		t.Fatal(err)
	}
	largest := MaximumTransactionBytes - len(frame) - 5 // a byte string of 2^16 bytes or more has a five-byte header
	payloads := map[string]canonical.Value{
		"commit body":           canonical.Map{"snapshot": canonical.Map{"objectId": clientFixtureObject()}, "state": canonical.Bytes{1, 2}, "receipts": canonical.Array{}},
		"largest bytes":         canonical.Bytes(make([]byte, largest)),
		"bytes one over":        canonical.Bytes(make([]byte, largest+1)),
		"deepest":               nested(71),
		"one level too deep":    nested(72),
		"most items":            make(canonical.Array, 99_994),
		"one item too many":     make(canonical.Array, 99_995),
		"two items too many":    make(canonical.Array, 99_996),
		"one item below most":   make(canonical.Array, 99_993),
		"not encodable payload": canonical.Map{"bad": func() {}},
	}
	for _, name := range []string{"most items", "one item too many", "two items too many", "one item below most"} {
		for index := range payloads[name].(canonical.Array) {
			payloads[name].(canonical.Array)[index] = int64(0)
		}
	}
	accepted := 0
	for name, payload := range payloads {
		want, wantErr := framed(payload)
		got, gotErr := storageDigest(domain, payload)
		if got != want || (gotErr == nil) != (wantErr == nil) {
			t.Fatalf("%s: digest %q, %v; framed encoding gives %q, %v", name, got, gotErr, want, wantErr)
		}
		if gotErr == nil {
			accepted++
		}
	}
	if accepted != 5 {
		t.Fatalf("%d payloads within the bounds, want 5", accepted)
	}
}

func TestCommitEncodesAMaximumStateAFewTimes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		_, _ = io.Copy(io.Discard, request.Body)
		response.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client, err := NewClient(ClientConfig{Endpoint: server.URL, KeyID: "fixture-storage", RootKey: clientFixtureKey(), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	request := clientFixtureCommit(t)
	request.State = make([]byte, MaximumStateBytes)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	// What Storage.Transaction does for one commit: digest, then send.
	if request.RequestDigest, err = CommitDigest(request); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CompareAndCommit(context.Background(), request); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("commit against an unavailable store = %v", err)
	}
	runtime.ReadMemStats(&after)
	// Each canonical encoding of the state allocates about twice its size; the
	// commit digest, its check and the request body need three encodings, and
	// the request keeps two copies of the state. Six encodings allocated 14x.
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 10*MaximumStateBytes {
		t.Fatalf("one commit of a %d byte state allocated %d bytes", MaximumStateBytes, allocated)
	}
}
