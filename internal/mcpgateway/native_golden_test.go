package mcpgateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/identity"
)

// The native aggregate and the policy digest are encoded by reflection over
// Go types, by field name and with an exact field count. Adding, renaming or
// removing a field of any type they reach therefore changes stored bytes or
// the digest of an unchanged configuration. These fixtures were written by a
// released build; a failure here means deployed state stops decoding or is
// rejected as a policy change, and needs a versioned decode path instead.

func goldenID(t *testing.T, kind identity.Kind, seed byte) identity.ID {
	t.Helper()
	id, err := (identity.Generator{Random: bytes.NewReader(bytes.Repeat([]byte{seed}, 16))}).New(kind)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func readGoldenHex(t *testing.T, path, wantSHA256 string) []byte {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := hex.DecodeString(strings.Join(strings.Fields(string(text)), ""))
	if err != nil {
		t.Fatal(err)
	}
	if digest := sha256.Sum256(encoded); hex.EncodeToString(digest[:]) != wantSHA256 {
		t.Fatalf("%s was edited: sha256=%x", path, digest)
	}
	return encoded
}

func TestNativeMCPStoredV3AggregateStillDecodes(t *testing.T) {
	encoded := readGoldenHex(t, "testdata/native-repository-v3.hex", "124c383de12a0310f1c7fd96826ff16098babdd35099b0dffcf2fd725e63caba")
	state, err := decodeNativeState(encoded, "native-retention-fixture", 64, 1<<20)
	if err != nil {
		t.Fatalf("a stored v3 aggregate no longer decodes: %v", err)
	}
	// One completed and one uncertain invocation of the same tool.
	if len(state.Repository.effects) != 2 || len(state.Repository.scopes) != 2 || len(state.Repository.active) != 1 ||
		len(state.Repository.claims) != 2 || len(state.Repository.providerStarts) != 2 || len(state.AuthorityGrants) != 2 ||
		len(state.ToolPermits) != 2 || len(state.WireInvocations) != 2 || len(state.ScopeWrittenAt) != 2 {
		t.Fatalf("stored v3 aggregate decoded differently: effects=%d scopes=%d active=%d claims=%d starts=%d grants=%d permits=%d wire=%d written=%d",
			len(state.Repository.effects), len(state.Repository.scopes), len(state.Repository.active), len(state.Repository.claims),
			len(state.Repository.providerStarts), len(state.AuthorityGrants), len(state.ToolPermits), len(state.WireInvocations), len(state.ScopeWrittenAt))
	}
	states := map[State]int{}
	for _, effect := range state.Repository.effects {
		states[effect.State]++
		if effect.ToolName != "repository.create" || len(effect.Attempts) != 1 || effect.Attempts[0].Negotiation.ConnectionGeneration == 0 {
			t.Fatalf("stored effect decoded differently: %s %d", effect.ToolName, len(effect.Attempts))
		}
	}
	if states[StateCompleted] != 1 || states[StateUncertain] != 1 {
		t.Fatalf("stored effect states decoded differently: %v", states)
	}
	for _, grant := range state.AuthorityGrants {
		if grant.ExpiresAtUnixNano != 1800000060123456789 {
			t.Fatalf("stored grant expiry decoded differently: %d", grant.ExpiresAtUnixNano)
		}
	}
}

func TestNativeMCPPolicyDigestOfFixedConfigurationIsStable(t *testing.T) {
	tenant, user := goldenID(t, identity.Tenant, 0x11), goldenID(t, identity.Subject, 0x12)
	configuration := Configuration{
		Bounds: Bounds{
			MaxAuthorityBytes: 256, MaxServerIDBytes: 128, MaxToolNameBytes: 128, MaxTargetRefBytes: 256,
			MaxProtocolVersionBytes: 32, MaxCredentialHandleBytes: 256, MaxAudienceBytes: 128, MaxInputBytes: 4096, MaxInputDepth: 16,
			MaxProviderRequestIDBytes: 256, MaxExternalCommitIDBytes: 256, MaxChunkBytes: 1024, MaxChunks: 32, MaxOutputBytes: 8192,
			MaxFailureBytes: 256, MaxEvents: 128, CancelTimeout: 2 * time.Second,
		},
		Servers: []ServerRegistration{{
			TenantID: tenant, UserID: user, ServerID: "internal-git", ProviderID: "http", Transport: TransportStreamableHTTP,
			TargetRef: "registry/internal-git", ProtocolVersion: streamableHTTPProtocol,
		}},
		Tools: []ToolRegistration{{
			TenantID: tenant, UserID: user, ServerID: "internal-git", ToolName: "repository.create", SideEffecting: true,
			ReplayPolicy: ReplayNever, MaxAutomaticRetries: 2, MaxConfirmationRetries: 1,
		}},
	}
	unavailable, err := NewUnavailableProvider("not configured")
	if err != nil {
		t.Fatal(err)
	}
	providers := map[string]ProductionProvider{
		"http": &nativeHTTPProvider{transport: &StreamableHTTPTransport{config: StreamableHTTPConfig{
			Targets: map[string]string{"registry/internal-git": "https://git.internal.example/mcp"}, ProtocolVersion: streamableHTTPProtocol,
			MaximumRequestBytes: 4096, MaximumResponseBytes: 8192, MaximumEvents: 8, MaximumConcurrentRequests: 2, RequestTimeout: time.Second,
		}}},
		"offline": &nativeUnavailableProvider{unavailable: unavailable},
	}
	digest, err := nativeFactoryPolicyDigest(configuration, providers)
	if err != nil {
		t.Fatal(err)
	}
	const want = "ba1cc1caeea8e694fc47b89e20cc817225436d148e84b6dc08ea0b22d9408d20"
	if hex.EncodeToString(digest[:]) != want {
		t.Fatalf("policy digest of an unchanged configuration changed: %x", digest)
	}
	configurationDigest, err := nativeConfigurationDigest(configuration)
	if err != nil {
		t.Fatal(err)
	}
	const wantConfiguration = "e4aac4f5bafd4b8a6e1eda9dfc4a68a3758cb470a5967d5ff54aa88f520cde90"
	if hex.EncodeToString(configurationDigest[:]) != wantConfiguration {
		t.Fatalf("configuration digest of an unchanged configuration changed: %x", configurationDigest)
	}
}
