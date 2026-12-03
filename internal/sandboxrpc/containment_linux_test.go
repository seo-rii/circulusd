//go:build linux

package sandboxrpc

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/sandboxd"
)

// containmentRunner states a kill domain on behalf of the runner it wraps.
type containmentRunner struct {
	sandboxd.Runner
	containment sandboxd.ProcessContainment
}

func (runner containmentRunner) ProcessContainment() sandboxd.ProcessContainment {
	return runner.containment
}

// The handshake tells the client which kill domain sandboxd's processes get,
// so a launch without per-process cgroups is visible (review 2026-12-02, X-2).
func TestSandboxWireHandshakeReportsProcessContainment(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		runner sandboxd.Runner
		want   string
	}{
		{name: "process group", runner: sandboxd.NewDevelopmentExecRunner(), want: "process-group"},
		{name: "cgroup", runner: containmentRunner{Runner: sandboxd.NewFakeRunner(), containment: sandboxd.ProcessContainmentCgroup}, want: "cgroup"},
		{name: "unstated", runner: sandboxd.NewFakeRunner(), want: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			server, client := startTestTransportWithRunner(t, test.runner)
			defer server.Close()
			defer client.Close()
			if got := client.ProcessContainment(); got != "" {
				t.Fatalf("ProcessContainment() before the handshake = %q, want empty", got)
			}
			if err := client.Ready(context.Background()); err != nil {
				t.Fatalf("Ready() error = %v", err)
			}
			if got := client.ProcessContainment(); got != test.want {
				t.Fatalf("ProcessContainment() = %q, want %q", got, test.want)
			}
			status := server.handler.processCapabilityStatus()
			if got := status.GetAttributes()[processContainmentAttribute]; got != test.want {
				t.Fatalf("capability attribute %s = %q, want %q", processContainmentAttribute, got, test.want)
			}
		})
	}
}

type containmentControlClient struct {
	wrongPeerSandboxControlClient
	attributes map[string]string
}

func (control containmentControlClient) Handshake(
	_ context.Context,
	request *connect.Request[v1.HandshakeRequest],
) (*connect.Response[v1.HandshakeResponse], error) {
	response := connect.NewResponse(&v1.HandshakeResponse{
		SelectedVersion:  protocolVersion(),
		MaximumFrameSize: maximumMessageBytes,
		DescriptorDigest: descriptorDigest(),
		ServerPeer:       v1.ProtocolPeer_PROTOCOL_PEER_SANDBOXD,
		Status: &v1.CapabilityStatus{
			Name:         processCapability,
			Availability: v1.CapabilityAvailability_CAPABILITY_AVAILABILITY_AVAILABLE,
			Attributes:   control.attributes,
		},
		NonceProof: nonceProof(
			request.Msg.GetOneTimeNonce(),
			request.Msg.GetSandboxId().GetValue(),
			request.Msg.GetSandboxGeneration(),
			v1.ProtocolPeer_PROTOCOL_PEER_SANDBOXD,
		),
	})
	response.Header().Set(sessionHeader, "containment-session")
	return response, nil
}

func TestSandboxRPCClientRejectsUnknownProcessContainment(t *testing.T) {
	t.Parallel()
	for name, attributes := range map[string]map[string]string{
		"unknown value":     {processContainmentAttribute: "none"},
		"unknown attribute": {processContainmentAttribute: "cgroup", "isolation": "strong"},
		"other attribute":   {"isolation": "strong"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server, client, _ := startTestTransport(t)
			defer server.Close()
			defer client.Close()
			client.control = containmentControlClient{attributes: attributes}
			if err := client.Ready(context.Background()); connect.CodeOf(err) != connect.CodeDataLoss {
				t.Fatalf("Ready(%v) error = %v, want data_loss", attributes, err)
			}
			if got := client.ProcessContainment(); got != "" {
				t.Fatalf("ProcessContainment() after a rejected handshake = %q, want empty", got)
			}
		})
	}
}
