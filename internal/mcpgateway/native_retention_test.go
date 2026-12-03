package mcpgateway

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/celldbridge"
	"github.com/hancomac/circulusd/internal/identity"
)

type nativeRetentionClock struct {
	mu  sync.Mutex
	now time.Time
}

func (clock *nativeRetentionClock) Now() time.Time {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.now
}

func (clock *nativeRetentionClock) Advance(duration time.Duration) {
	clock.mu.Lock()
	clock.now = clock.now.Add(duration)
	clock.mu.Unlock()
}

type nativeRetentionFixture struct {
	nativeFactoryFixture
	clock   *nativeRetentionClock
	gateway *Gateway
	input   canonical.Value
}

// A small aggregate makes the lifetime record ceiling reachable in a test.
func newNativeRetentionFixture(t *testing.T, url string, records int, transport StreamableHTTPConfig) nativeRetentionFixture {
	t.Helper()
	fixture := newNativeHTTPFixture(t, url)
	clock := &nativeRetentionClock{now: fixture.now}
	repository, err := newNativeRepository(fixture.source, fixture.factory.repository.binding, fixture.factory.repository.check, "native-retention-fixture", records, 1<<20, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	factory, err := newNativeFactory(repository, fixture.configuration, map[string]NativeProviderConfig{fixture.effect.ProviderID: {StreamableHTTP: &transport}})
	if err != nil {
		t.Fatal(err)
	}
	fixture.factory = factory
	gateway, err := NewProductionGateway(fixture.configuration, qualifyNativeFactory(t, fixture))
	if err != nil {
		t.Fatal(err)
	}
	input, err := canonical.Decode(fixture.effect.InputCanonical, canonical.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	return nativeRetentionFixture{fixture, clock, gateway, input}
}

// call provisions fresh authority for a new turn and invocation, then runs one
// complete Gateway admission and provider attempt.
func (fixture nativeRetentionFixture) call(t *testing.T, label string) (Effect, error) {
	t.Helper()
	ctx := context.Background()
	scope := fixture.effect.Scope
	scope.TurnID, scope.EffectID, scope.InvocationID = mustID(t, identity.Turn), mustID(t, identity.Effect), mustID(t, identity.Invocation)
	bearer := OpaqueAuthority("native retention bearer " + label + scope.InvocationID.String())
	digest, err := NativeBearerDigest(bearer)
	if err != nil {
		t.Fatal(err)
	}
	grant := fixture.grant
	grant.BearerDigest, grant.Scope = digest, scope
	grant.ExpiresAtUnixNano = fixture.clock.Now().Add(time.Minute).UnixNano()
	if err := fixture.factory.ProvisionGrant(ctx, grant); err != nil {
		return Effect{}, fmt.Errorf("provision: %w", err)
	}
	admitted, err := fixture.gateway.Admit(ctx, AdmissionRequest{Authority: bearer, EffectID: scope.EffectID, InvocationID: scope.InvocationID, RequestDigest: fixture.effect.RequestDigest,
		Call: CallRequest{ServerID: fixture.effect.ServerID, ToolName: fixture.effect.ToolName, Input: fixture.input}})
	if err != nil {
		return Effect{}, fmt.Errorf("admit: %w", err)
	}
	return fixture.gateway.Execute(ctx, bearer, admitted, discardSink())
}

func (fixture nativeRetentionFixture) state(t *testing.T) *nativeRepositoryState {
	t.Helper()
	fixture.source.mu.Lock()
	encoded := append([]byte(nil), fixture.source.state...)
	fixture.source.mu.Unlock()
	state, err := decodeNativeState(encoded, fixture.factory.repository.objectID, fixture.factory.repository.maximumRecords, fixture.factory.repository.maximumBytes)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestNativeMCPSettledInvocationsDoNotExhaustSharedRecords(t *testing.T) {
	server := nativeHTTPTestServer(t, nativeHTTPResult)
	fixture := newNativeRetentionFixture(t, server.URL, 8, testMCPHTTPConfig(server.URL))
	for index := range 40 {
		completed, err := fixture.call(t, fmt.Sprint(index))
		if err != nil || completed.State != StateCompleted {
			t.Fatalf("call %d after settled history: state=%s error=%v", index, completed.State, err)
		}
		// Expired authority plus the retention window makes the settled call,
		// its claims, permits, wire row, grant and turn fence unreachable.
		fixture.clock.Advance(nativeMaximumGrantLifetime + defaultNativeSettledRetention + time.Minute)
	}
	state := fixture.state(t)
	if records := len(state.Repository.effects) + len(state.AuthorityGrants) + len(state.ToolPermits) + len(state.WireInvocations) + len(state.Repository.scopes); records > 8 {
		t.Fatalf("settled records were retained: %d", records)
	}
}

func TestNativeMCPSettledInvocationRemainsReadableUntilRetentionEnds(t *testing.T) {
	server := nativeHTTPTestServer(t, nativeHTTPResult)
	fixture := newNativeRetentionFixture(t, server.URL, 64, testMCPHTTPConfig(server.URL))
	completed, err := fixture.call(t, "readable")
	if err != nil || completed.State != StateCompleted {
		t.Fatalf("call: state=%s error=%v", completed.State, err)
	}
	invocation := completed.Scope.InvocationID.String()
	fixture.clock.Advance(time.Minute + defaultNativeSettledRetention - time.Second)
	if _, err := nativeStateOperation(context.Background(), fixture.factory.repository, func(*nativeRepositoryState) (struct{}, error) { return struct{}{}, nil }); err != nil {
		t.Fatal(err)
	}
	state := fixture.state(t)
	if _, found := state.Repository.effects[invocation]; !found || len(state.AuthorityGrants) != 1 || len(state.WireInvocations) != 1 {
		t.Fatal("settled invocation was pruned before its retention window ended")
	}
	fixture.clock.Advance(2 * time.Second)
	if _, err := nativeStateOperation(context.Background(), fixture.factory.repository, func(*nativeRepositoryState) (struct{}, error) { return struct{}{}, nil }); err != nil {
		t.Fatal(err)
	}
	state = fixture.state(t)
	if _, found := state.Repository.effects[invocation]; found || len(state.AuthorityGrants) != 0 || len(state.ToolPermits) != 0 || len(state.WireInvocations) != 0 ||
		len(state.Repository.claims) != 0 || len(state.Repository.providerStarts) != 0 {
		t.Fatal("settled invocation outlived its retention window")
	}
	// The turn fence outlives every grant that could have been issued before
	// its last write, so a stale provisioning replay is still rejected.
	if len(state.Repository.scopes) != 1 {
		t.Fatal("turn fence was pruned while a pre-rotation grant could still be valid")
	}
}

// nativeRetentionCall provisions fresh authority for the given scope and runs
// one complete Gateway admission and provider attempt for it.
func (fixture nativeRetentionFixture) callScope(t *testing.T, label string, scope ValidatedAuthority) (Effect, error) {
	t.Helper()
	ctx := context.Background()
	bearer := OpaqueAuthority("native retention bearer " + label + scope.InvocationID.String())
	digest, err := NativeBearerDigest(bearer)
	if err != nil {
		t.Fatal(err)
	}
	grant := fixture.grant
	grant.BearerDigest, grant.Scope = digest, scope
	grant.ExpiresAtUnixNano = fixture.clock.Now().Add(time.Minute).UnixNano()
	if err := fixture.factory.ProvisionGrant(ctx, grant); err != nil {
		return Effect{}, fmt.Errorf("provision: %w", err)
	}
	admitted, err := fixture.gateway.Admit(ctx, AdmissionRequest{Authority: bearer, EffectID: scope.EffectID, InvocationID: scope.InvocationID, RequestDigest: fixture.effect.RequestDigest,
		Call: CallRequest{ServerID: fixture.effect.ServerID, ToolName: fixture.effect.ToolName, Input: fixture.input}})
	if err != nil {
		return Effect{}, fmt.Errorf("admit: %w", err)
	}
	if admitted.Terminal() {
		return admitted, nil
	}
	return fixture.gateway.Execute(ctx, bearer, admitted, discardSink())
}

func (fixture nativeRetentionFixture) compact(t *testing.T) *nativeRepositoryState {
	t.Helper()
	if _, err := nativeStateOperation(context.Background(), fixture.factory.repository, func(*nativeRepositoryState) (struct{}, error) { return struct{}{}, nil }); err != nil {
		t.Fatal(err)
	}
	return fixture.state(t)
}

func nativeRPCErrorServer(t *testing.T, healthy *atomic.Bool, toolCalls *atomic.Int32) string {
	t.Helper()
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		toolCalls.Add(1)
		if healthy.Load() {
			nativeHTTPResult(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		message, _ := decodeMCPMessage(body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32000,"message":"unknown"}}`, message.ID)
	})
	return server.URL
}

func TestNativeMCPUnsettledInvocationIsRetainedUntilItsDeadline(t *testing.T) {
	var healthy atomic.Bool
	var toolCalls atomic.Int32
	url := nativeRPCErrorServer(t, &healthy, &toolCalls)
	fixture := newNativeRetentionFixture(t, url, 64, testMCPHTTPConfig(url))
	uncertain, err := fixture.call(t, "uncertain")
	if err != nil || uncertain.State != StateUncertain {
		t.Fatalf("call: state=%s error=%v", uncertain.State, err)
	}
	invocation := uncertain.Scope.InvocationID.String()
	// The grant expires after one minute. The settled window alone never
	// prunes an unknown outcome.
	fixture.clock.Advance(time.Minute + defaultNativeUnsettledRetention - time.Second)
	state := fixture.compact(t)
	if _, found := state.Repository.effects[invocation]; !found || len(state.AuthorityGrants) != 1 || len(state.WireInvocations) != 1 || len(state.Repository.active) != 1 || len(state.Retired) != 0 {
		t.Fatal("an unsettled outcome lost its recovery records before its deadline")
	}
	fixture.clock.Advance(2 * time.Second)
	state = fixture.compact(t)
	if len(state.Repository.effects) != 0 || len(state.AuthorityGrants) != 0 || len(state.ToolPermits) != 0 || len(state.WireInvocations) != 0 ||
		len(state.Repository.claims) != 0 || len(state.Repository.providerStarts) != 0 || len(state.Repository.cancellationClaims) != 0 || len(state.Repository.active) != 0 {
		t.Fatal("an unsettled outcome outlived its deadline")
	}
	if retired, found := state.Retired[invocation]; !found || !retired.Unsettled || retired.RetiredAtUnixNano != fixture.clock.Now().UnixNano() {
		t.Fatalf("unsettled invocation left no retired record: %+v", state.Retired)
	}
	if _, err := fixture.factory.repository.Load(context.Background(), uncertain.Scope.InvocationID); !errors.Is(err, ErrInvocationNotFound) {
		t.Fatalf("retired invocation still loads: %v", err)
	}
	// The unknown outcome must not turn into a second dispatch.
	healthy.Store(true)
	before := toolCalls.Load()
	if _, err := fixture.callScope(t, "after-deadline", uncertain.Scope); !errors.Is(err, ErrInvocationRetired) || toolCalls.Load() != before {
		t.Fatalf("retired unsettled invocation was provisioned again: error=%v calls=%d", err, toolCalls.Load()-before)
	}
}

func TestNativeMCPUnsettledInvocationsDoNotExhaustSharedRecords(t *testing.T) {
	var healthy atomic.Bool
	var toolCalls atomic.Int32
	url := nativeRPCErrorServer(t, &healthy, &toolCalls)
	fixture := newNativeRetentionFixture(t, url, 8, testMCPHTTPConfig(url))
	for index := range 40 {
		uncertain, err := fixture.call(t, fmt.Sprint(index))
		if err != nil || uncertain.State != StateUncertain {
			t.Fatalf("call %d after unsettled history: state=%s error=%v", index, uncertain.State, err)
		}
		fixture.clock.Advance(time.Minute + defaultNativeUnsettledRetention + time.Second)
	}
	healthy.Store(true)
	completed, err := fixture.call(t, "healthy")
	if err != nil || completed.State != StateCompleted {
		t.Fatalf("healthy call after unsettled history: state=%s error=%v", completed.State, err)
	}
	state := fixture.state(t)
	if records := len(state.Repository.effects) + len(state.AuthorityGrants) + len(state.ToolPermits) + len(state.WireInvocations); records > 8 {
		t.Fatalf("unsettled records were retained: %d", records)
	}
	if len(state.Retired) > nativeRetiredRetention(8) {
		t.Fatalf("retired records exceed their bound: %d", len(state.Retired))
	}
}

func TestNativeMCPRetiredSettledInvocationIsNotDispatchedAgain(t *testing.T) {
	var toolCalls atomic.Int32
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		toolCalls.Add(1)
		nativeHTTPResult(w, r)
	})
	fixture := newNativeRetentionFixture(t, server.URL, 64, testMCPHTTPConfig(server.URL))
	scope := fixture.effect.Scope
	scope.TurnID, scope.EffectID, scope.InvocationID = mustID(t, identity.Turn), mustID(t, identity.Effect), mustID(t, identity.Invocation)
	first, err := fixture.callScope(t, "first", scope)
	if err != nil || first.State != StateCompleted || toolCalls.Load() != 1 {
		t.Fatalf("first: state=%s error=%v", first.State, err)
	}
	// Inside the settled window a replay reads the retained result.
	fixture.clock.Advance(30 * time.Minute)
	replayed, err := fixture.callScope(t, "inside-window", scope)
	if err != nil || !sameEffect(replayed, first) || toolCalls.Load() != 1 {
		t.Fatalf("replay inside the window: error=%v calls=%d", err, toolCalls.Load())
	}
	// Its own grant now keeps the records for another window.
	fixture.clock.Advance(time.Minute + defaultNativeSettledRetention + time.Second)
	if _, err := fixture.callScope(t, "after-window", scope); !errors.Is(err, ErrInvocationRetired) || toolCalls.Load() != 1 {
		t.Fatalf("pruned settled invocation was dispatched again: error=%v calls=%d", err, toolCalls.Load())
	}
	// A refused operation commits nothing, including its compaction.
	state := fixture.compact(t)
	if retired, found := state.Retired[scope.InvocationID.String()]; !found || retired.Unsettled || len(state.AuthorityGrants) != 0 {
		t.Fatalf("settled invocation left no retired record: %+v", state.Retired)
	}
	// The record itself is bounded: it ends with the longest grant that could
	// have been issued before the invocation was retired.
	fixture.clock.Advance(nativeMaximumGrantLifetime + defaultNativeSettledRetention - time.Second)
	if state := fixture.compact(t); len(state.Retired) != 1 {
		t.Fatal("retired record ended before its retention")
	}
	fixture.clock.Advance(2 * time.Second)
	if state := fixture.compact(t); len(state.Retired) != 0 {
		t.Fatal("retired record outlived its retention")
	}
}

func TestNativeMCPUnusedGrantLeavesNoRetiredRecord(t *testing.T) {
	server := nativeHTTPTestServer(t, nativeHTTPResult)
	fixture := newNativeRetentionFixture(t, server.URL, 64, testMCPHTTPConfig(server.URL))
	scope := fixture.effect.Scope
	scope.TurnID, scope.EffectID, scope.InvocationID = mustID(t, identity.Turn), mustID(t, identity.Effect), mustID(t, identity.Invocation)
	digest, err := NativeBearerDigest(OpaqueAuthority("never used"))
	if err != nil {
		t.Fatal(err)
	}
	grant := fixture.grant
	grant.BearerDigest, grant.Scope, grant.ExpiresAtUnixNano = digest, scope, fixture.clock.Now().Add(time.Minute).UnixNano()
	if err := fixture.factory.ProvisionGrant(context.Background(), grant); err != nil {
		t.Fatal(err)
	}
	fixture.clock.Advance(time.Minute + defaultNativeSettledRetention + time.Second)
	if state := fixture.compact(t); len(state.AuthorityGrants) != 0 || len(state.Retired) != 0 {
		t.Fatalf("unused grant: grants=%d retired=%d", len(state.AuthorityGrants), len(state.Retired))
	}
	// Nothing ran, so a later first use of the invocation is still allowed.
	if completed, err := fixture.callScope(t, "first-use", scope); err != nil || completed.State != StateCompleted {
		t.Fatalf("first use after an expired unused grant: state=%s error=%v", completed.State, err)
	}
}

func TestNativeMCPRetiredRecordsAreEvictedOldestFirst(t *testing.T) {
	server := nativeHTTPTestServer(t, nativeHTTPResult)
	fixture := newNativeRetentionFixture(t, server.URL, 8, testMCPHTTPConfig(server.URL))
	var scopes []ValidatedAuthority
	for index := range 6 {
		scope := fixture.effect.Scope
		scope.TurnID, scope.EffectID, scope.InvocationID = mustID(t, identity.Turn), mustID(t, identity.Effect), mustID(t, identity.Invocation)
		if completed, err := fixture.callScope(t, fmt.Sprint(index), scope); err != nil || completed.State != StateCompleted {
			t.Fatalf("call %d: state=%s error=%v", index, completed.State, err)
		}
		scopes = append(scopes, scope)
		fixture.clock.Advance(time.Minute + defaultNativeSettledRetention + time.Second)
	}
	state := fixture.compact(t)
	keep := nativeRetiredRetention(8)
	if len(state.Retired) != keep {
		t.Fatalf("retired records = %d, want %d", len(state.Retired), keep)
	}
	for index, scope := range scopes {
		if _, found := state.Retired[scope.InvocationID.String()]; found != (index >= len(scopes)-keep) {
			t.Fatalf("retired record %d kept=%v", index, found)
		}
	}
}

// The fixture is a v3 aggregate written by the release that preceded retired
// invocations: one completed and one uncertain invocation, both with grants
// that expired one minute after 1800000000123456789.
func TestNativeMCPRepositoryReadsStoredV3State(t *testing.T) {
	text, err := os.ReadFile("testdata/native-repository-v3.hex")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := hex.DecodeString(strings.Join(strings.Fields(string(text)), ""))
	if err != nil {
		t.Fatal(err)
	}
	const objectID = "native-retention-fixture"
	state, err := decodeNativeState(encoded, objectID, 64, 1<<20)
	if err != nil {
		t.Fatalf("stored v3 state did not reopen: %v", err)
	}
	if len(state.Repository.effects) != 2 || len(state.AuthorityGrants) != 2 || len(state.WireInvocations) != 2 || len(state.Repository.scopes) != 2 ||
		len(state.ScopeWrittenAt) != 2 || len(state.Repository.active) != 1 || len(state.Retired) != 0 {
		t.Fatalf("stored v3 state changed: effects=%d grants=%d wire=%d scopes=%d written=%d active=%d retired=%d", len(state.Repository.effects), len(state.AuthorityGrants),
			len(state.WireInvocations), len(state.Repository.scopes), len(state.ScopeWrittenAt), len(state.Repository.active), len(state.Retired))
	}
	if _, err := decodeNativeState(append(bytes.Clone(encoded), 0), objectID, 64, 1<<20); err == nil {
		t.Fatal("non-canonical v3 state reopened")
	}
	// It upgrades in place, and both retention rules then apply to it.
	server := nativeHTTPTestServer(t, nativeHTTPResult)
	fixture := newNativeRetentionFixture(t, server.URL, 64, testMCPHTTPConfig(server.URL))
	fixture.source.mu.Lock()
	fixture.source.state = encoded
	fixture.source.mu.Unlock()
	written := time.Unix(0, 1800000000123456789)
	fixture.clock.Advance(written.Add(time.Minute + defaultNativeSettledRetention + time.Second).Sub(fixture.clock.Now()))
	upgraded := fixture.compact(t)
	if len(upgraded.Repository.effects) != 1 || len(upgraded.Retired) != 1 {
		t.Fatalf("settled v3 invocation: effects=%d retired=%d", len(upgraded.Repository.effects), len(upgraded.Retired))
	}
	fixture.clock.Advance(defaultNativeUnsettledRetention)
	upgraded = fixture.compact(t)
	if len(upgraded.Repository.effects) != 0 || len(upgraded.AuthorityGrants) != 0 || len(upgraded.WireInvocations) != 0 || len(upgraded.Repository.active) != 0 || len(upgraded.Retired) != 2 {
		t.Fatalf("unsettled v3 invocation: effects=%d retired=%d", len(upgraded.Repository.effects), len(upgraded.Retired))
	}
}

func nativeServerRequestFlood(requests int, sent *atomic.Int32, replies *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		message, _ := decodeMCPMessage(body)
		if message.Method == "" {
			replies.Add(1)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		var stream strings.Builder
		for index := range requests {
			sent.Add(1)
			fmt.Fprintf(&stream, "data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"roots/list\",\"params\":{}}\n\n", index+1)
		}
		fmt.Fprintf(&stream, "data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[]}}\n\n", message.ID)
		fmt.Fprint(w, stream.String())
	}
}

func TestNativeMCPServerRequestFloodCannotExhaustSharedAudits(t *testing.T) {
	var flood atomic.Bool
	flood.Store(true)
	var sent, replies atomic.Int32
	server := nativeHTTPTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests := 1
		if flood.Load() {
			requests = 200
		}
		nativeServerRequestFlood(requests, &sent, &replies)(w, r)
	})
	transport := testMCPHTTPConfig(server.URL)
	transport.MaximumEvents, transport.MaximumResponseBytes = 4096, 1<<20
	transport.RequestTimeout = 10 * time.Second
	fixture := newNativeRetentionFixture(t, server.URL, 32, transport)
	flooded, err := fixture.call(t, "flood")
	if err != nil || flooded.State == StateCompleted {
		t.Fatalf("flooding server completed its call: state=%s error=%v", flooded.State, err)
	}
	if replies.Load() != nativeMaximumServerRequestDenials {
		t.Fatalf("denials answered = %d, want %d", replies.Load(), nativeMaximumServerRequestDenials)
	}
	state := fixture.state(t)
	if len(state.DeliveredAudits) > nativeDeliveredAuditRetention(fixture.factory.repository.maximumRecords) || len(state.Repository.pendingAudits) != 0 {
		t.Fatalf("flood retained audits: delivered=%d pending=%d", len(state.DeliveredAudits), len(state.Repository.pendingAudits))
	}
	limited := 0
	for _, event := range state.DeliveredAudits {
		if event.Reason == "server request limit exceeded" && event.InvocationID == flooded.Scope.InvocationID {
			limited++
		}
	}
	if limited != 1 {
		t.Fatalf("limit audits = %d, want 1", limited)
	}
	// Later ordinary calls and their own denial audits still commit.
	flood.Store(false)
	before := replies.Load()
	for index := range 3 {
		completed, err := fixture.call(t, fmt.Sprint("after-flood-", index))
		if err != nil || completed.State != StateCompleted || replies.Load() != before+int32(index)+1 {
			t.Fatalf("call %d after flood: state=%s error=%v replies=%d", index, completed.State, err, replies.Load())
		}
	}
}

func TestNativeMCPFenceRetentionStillRejectsStaleProvisioning(t *testing.T) {
	server := nativeHTTPTestServer(t, nativeHTTPResult)
	fixture := newNativeRetentionFixture(t, server.URL, 64, testMCPHTTPConfig(server.URL))
	completed, err := fixture.call(t, "fenced")
	if err != nil || completed.State != StateCompleted {
		t.Fatalf("call: state=%s error=%v", completed.State, err)
	}
	stale := completed.Scope
	stale.EffectID, stale.InvocationID = mustID(t, identity.Effect), mustID(t, identity.Invocation)
	rotated := stale
	rotated.Generations.Placement++
	if err := fixture.factory.repository.SetCurrentAuthority(context.Background(), rotated); err != nil {
		t.Fatal(err)
	}
	rotatedAt := fixture.clock.Now()
	provisionStale := func() error {
		digest, err := NativeBearerDigest(OpaqueAuthority("stale pre-rotation bearer"))
		if err != nil {
			t.Fatal(err)
		}
		grant := fixture.grant
		grant.BearerDigest, grant.Scope, grant.ExpiresAtUnixNano = digest, stale, fixture.clock.Now().Add(time.Minute).UnixNano()
		return fixture.factory.ProvisionGrant(context.Background(), grant)
	}
	fixture.clock.Advance(time.Minute + defaultNativeSettledRetention + time.Second)
	if err := provisionStale(); err == nil {
		t.Fatal("pruning the settled invocation re-admitted a stale fence")
	}
	if _, err := nativeStateOperation(context.Background(), fixture.factory.repository, func(*nativeRepositoryState) (struct{}, error) { return struct{}{}, nil }); err != nil {
		t.Fatal(err)
	}
	if state := fixture.state(t); len(state.Repository.effects) != 0 || len(state.Repository.scopes) != 1 {
		t.Fatalf("settled invocation or rotated fence: effects=%d scopes=%d", len(state.Repository.effects), len(state.Repository.scopes))
	}
	fixture.clock.Advance(rotatedAt.Add(nativeMaximumGrantLifetime+defaultNativeSettledRetention).Sub(fixture.clock.Now()) - time.Second)
	if err := provisionStale(); err == nil {
		t.Fatal("fence was pruned before every pre-rotation grant expired")
	}
	fixture.clock.Advance(2 * time.Second)
	if _, err := nativeStateOperation(context.Background(), fixture.factory.repository, func(*nativeRepositoryState) (struct{}, error) { return struct{}{}, nil }); err != nil {
		t.Fatal(err)
	}
	if state := fixture.state(t); len(state.Repository.scopes) != 0 || len(state.ScopeWrittenAt) != 0 {
		t.Fatal("an unreferenced fence outlived its retention")
	}
}

func TestNativeMCPRepositoryReadsExactV2State(t *testing.T) {
	server := nativeHTTPTestServer(t, nativeHTTPResult)
	fixture := newNativeRetentionFixture(t, server.URL, 64, testMCPHTTPConfig(server.URL))
	completed, err := fixture.call(t, "legacy")
	if err != nil || completed.State != StateCompleted {
		t.Fatalf("call: state=%s error=%v", completed.State, err)
	}
	state := fixture.state(t)
	current := nativeWire(state.Repository, fixture.factory.repository.objectID)
	current.PolicyDigest, current.AuthorityGrants, current.ToolPermits, current.DeliveredAudits = state.PolicyDigest, state.AuthorityGrants, state.ToolPermits, state.DeliveredAudits
	current.WireInvocations = state.WireInvocations
	var legacy nativeRepositoryWireV2
	from, to := reflect.ValueOf(current), reflect.ValueOf(&legacy).Elem()
	for i := 0; i < to.NumField(); i++ {
		to.Field(i).Set(from.FieldByName(to.Type().Field(i).Name))
	}
	legacy.Protocol = nativeRepositoryProtocolV2
	value, err := nativeEncodeValue(reflect.ValueOf(legacy))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := canonical.Encode(value, nativeStateOptions(fixture.factory.repository.maximumBytes))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeNativeState(encoded, fixture.factory.repository.objectID, 64, fixture.factory.repository.maximumBytes)
	if err != nil || !reflect.DeepEqual(decoded.Repository.effects, state.Repository.effects) || len(decoded.ScopeWrittenAt) != 0 {
		t.Fatalf("exact v2 state did not reopen: %v", err)
	}
	if _, err := decodeNativeState(append(encoded, 0), fixture.factory.repository.objectID, 64, fixture.factory.repository.maximumBytes); err == nil {
		t.Fatal("non-canonical v2 state reopened")
	}
	fixture.source.mu.Lock()
	fixture.source.state = encoded
	fixture.source.mu.Unlock()
	if _, err := fixture.factory.repository.Load(context.Background(), completed.Scope.InvocationID); err != nil {
		t.Fatal(err)
	}
	if upgraded := fixture.state(t); len(upgraded.ScopeWrittenAt) != len(upgraded.Repository.scopes) {
		t.Fatal("v2 fences did not receive conservative write times")
	}
}

func TestNativeMCPRepositoryRetentionConfiguration(t *testing.T) {
	fixture := newNativeHTTPFixture(t, "http://127.0.0.1:1")
	source := &nativeHTTPSharedSource{mcpRuntimeProof: fixture.proofs.runtimeProof, objects: make(map[string]celldbridge.Snapshot)}
	storage, err := celldbridge.New(celldbridge.Config{Transport: verifyMCPProduction(t, fixture.proofs, celldbridge.NativeTransport(source)), Bounds: celldbridge.Bounds{MaxStateBytes: 1 << 20, MaxReceiptResponseBytes: 4096, MaxCapabilityClaims: 8, MaxCapabilityClaimBytes: 1024, MaxReceiptLookups: 4, MaxReceiptWrites: 4, MaxTransactionBytes: 2 << 20}, MaximumAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	config := NativeRepositoryConfig{Source: verifyMCPProduction(t, fixture.proofs, storage), ObjectID: "native-retention-config", MaximumRecords: 128, MaximumStateBytes: 1 << 20}
	for _, retention := range []time.Duration{-time.Second, maximumNativeSettledRetention + time.Second} {
		config.SettledRetention = retention
		if _, err := NewNativeRepository(config); !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatalf("retention %s: %v", retention, err)
		}
	}
	config.SettledRetention = 0
	for _, retention := range []time.Duration{-time.Second, maximumNativeUnsettledRetention + time.Second} {
		config.UnsettledRetention = retention
		if _, err := NewNativeRepository(config); !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatalf("unsettled retention %s: %v", retention, err)
		}
	}
	for retention, want := range map[time.Duration]time.Duration{0: defaultNativeUnsettledRetention, time.Hour: time.Hour} {
		config.UnsettledRetention = retention
		repository, err := NewNativeRepository(config)
		if err != nil || repository.unsettledRetention != want {
			t.Fatalf("unsettled retention %s: %v", retention, err)
		}
	}
	config.UnsettledRetention = 0
	for retention, want := range map[time.Duration]time.Duration{0: defaultNativeSettledRetention, time.Minute: time.Minute} {
		config.SettledRetention = retention
		repository, err := NewNativeRepository(config)
		if err != nil || repository.retention != want {
			t.Fatalf("retention %s: %v", retention, err)
		}
	}
}
