package mcpgateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hancomac/circulusd/internal/canonical"
)

// nativeMemoServer answers tools/call with a result, or with a JSON-RPC error
// (an unknown outcome) while failing is set.
func nativeMemoServer(t *testing.T, failing *atomic.Bool, payload string) *httptest.Server {
	t.Helper()
	return nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		message, _ := decodeMCPMessage(body)
		w.Header().Set("Content-Type", "application/json")
		if failing != nil && failing.Load() {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"unknown"}}`, message.ID)
			return
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"%s"}]}}`, message.ID, payload)
	})
}

func (fixture nativeRetentionFixture) storedBytes() []byte {
	fixture.source.mu.Lock()
	defer fixture.source.mu.Unlock()
	return bytes.Clone(fixture.source.state)
}

func (fixture nativeRetentionFixture) storeBytes(encoded []byte) {
	fixture.source.mu.Lock()
	defer fixture.source.mu.Unlock()
	fixture.source.state, fixture.source.revision = bytes.Clone(encoded), fixture.source.revision+1
}

func nativeNoopOperation(repository *NativeRepository) error {
	_, err := nativeStateOperation(context.Background(), repository, func(*nativeRepositoryState) (struct{}, error) { return struct{}{}, nil })
	return err
}

// Every aggregate the repository writes must pass the full decode, since a
// repository reading its own bytes back skips the checks they already passed.
func TestNativeMCPRepositoryWritesOnlyFullyDecodableState(t *testing.T) {
	var failing atomic.Bool
	url := nativeMemoServer(t, &failing, "memo result").URL
	fixture := newNativeRetentionFixture(t, url, 64, testMCPHTTPConfig(url))
	for index, want := range []State{StateCompleted, StateUncertain, StateCompleted} {
		failing.Store(want == StateUncertain)
		effect, err := fixture.call(t, fmt.Sprint("memo-", index))
		if err != nil || effect.State != want {
			t.Fatalf("call %d: state=%s error=%v", index, effect.State, err)
		}
		// fixture.state decodes through decodeNativeState, the full path.
		state := fixture.state(t)
		if len(state.WireInvocations) != index+1 || !fixture.factory.repository.encoded.produced(fixture.storedBytes()) {
			t.Fatalf("call %d: stored state was not written by this repository", index)
		}
	}
}

func TestNativeMCPRepositoryVerifiesStateItDidNotEncode(t *testing.T) {
	url := nativeMemoServer(t, nil, "memo result").URL
	fixture := newNativeRetentionFixture(t, url, 64, testMCPHTTPConfig(url))
	if effect, err := fixture.call(t, "memo"); err != nil || effect.State != StateCompleted {
		t.Fatalf("call: state=%s error=%v", effect.State, err)
	}
	repository := fixture.factory.repository
	valid := fixture.storedBytes()
	if !repository.encoded.produced(valid) {
		t.Fatal("the repository did not remember its own encoding")
	}

	// Canonical bytes of a state that fails validation: one effect whose
	// request digest no longer matches its input.
	value, err := canonical.Decode(valid, nativeStateOptions(repository.maximumBytes))
	if err != nil {
		t.Fatal(err)
	}
	var wire nativeRepositoryWire
	if err := nativeDecodeValue(value, reflect.ValueOf(&wire).Elem()); err != nil || len(wire.Effects) != 1 {
		t.Fatalf("decode wire: %v", err)
	}
	for key, effect := range wire.Effects {
		effect.RequestDigest[0] ^= 1
		wire.Effects[key] = effect
	}
	tamperedValue, err := nativeEncodeValue(reflect.ValueOf(wire))
	if err != nil {
		t.Fatal(err)
	}
	tampered, err := canonical.Encode(tamperedValue, nativeStateOptions(repository.maximumBytes))
	if err != nil {
		t.Fatal(err)
	}
	fixture.storeBytes(tampered)
	if err := nativeNoopOperation(repository); !errors.Is(err, ErrStoreUnavailable) {
		t.Fatalf("invalid state written by another party was accepted: %v", err)
	}
	if !bytes.Equal(fixture.storedBytes(), tampered) {
		t.Fatal("a rejected state was overwritten")
	}

	// The valid bytes are read again, and a fresh repository without the
	// memo reads what this one writes.
	fixture.storeBytes(valid)
	if effect, err := fixture.call(t, "memo-again"); err != nil || effect.State != StateCompleted {
		t.Fatalf("call after restore: state=%s error=%v", effect.State, err)
	}
	reopened, err := newNativeRepository(fixture.source, repository.binding, repository.check, repository.objectID, repository.maximumRecords, repository.maximumBytes, fixture.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.encoded.produced(fixture.storedBytes()) {
		t.Fatal("a new repository trusted bytes it never encoded")
	}
	if err := nativeNoopOperation(reopened); err != nil || !reopened.encoded.produced(fixture.storedBytes()) {
		t.Fatalf("fresh repository: %v", err)
	}
}

// nativeStateBenchmarkFixture fills one aggregate with completed calls that
// each retain a 7 KB result. The fixture helpers take a *testing.T, which a
// benchmark does not have, so the server is closed through b.
func nativeStateBenchmarkFixture(b *testing.B, calls int) nativeRetentionFixture {
	b.Helper()
	t := &testing.T{}
	server := nativeMemoServer(t, nil, strings.Repeat("x", 7000))
	b.Cleanup(server.Close)
	url := server.URL
	fixture := newNativeRetentionFixture(t, url, 4096, testMCPHTTPConfig(url))
	for index := range calls {
		if effect, err := fixture.call(t, fmt.Sprint("bench-", index)); err != nil || effect.State != StateCompleted {
			b.Fatalf("call %d: state=%s error=%v", index, effect.State, err)
		}
	}
	return fixture
}

func BenchmarkNativeStateReadOnlyOperation(b *testing.B) {
	fixture := nativeStateBenchmarkFixture(b, 24)
	b.ResetTimer()
	for b.Loop() {
		if err := nativeNoopOperation(fixture.factory.repository); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNativeStateWriteOperation(b *testing.B) {
	fixture := nativeStateBenchmarkFixture(b, 24)
	b.ResetTimer()
	for b.Loop() {
		if _, err := nativeStateOperation(context.Background(), fixture.factory.repository, func(state *nativeRepositoryState) (struct{}, error) {
			state.Repository.nonce++
			return struct{}{}, nil
		}); err != nil {
			b.Fatal(err)
		}
	}
}
