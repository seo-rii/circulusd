//go:build linux

package doctoruds

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/conformance"
	"github.com/hancomac/circulusd/internal/controlrpc"
)

func TestControlRPCQueryForwardsSocketOwnerAndGroupExpectations(t *testing.T) {
	directory := shortSocketDirectory(t)
	group := uint32(os.Getegid())
	owner := uint32(os.Geteuid())
	path := filepath.Join(directory, Platformd+".sock")
	server, err := controlrpc.ListenServer(controlrpc.ServerConfig{
		SocketPath:     path,
		SocketGroupGID: &group,
		AllowedUIDs:    []uint32{owner},
		Capabilities:   staticCapabilities(Platformd),
	})
	if err != nil {
		t.Fatalf("ListenServer() error = %v", err)
	}
	serveContext, cancelServe := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Serve(serveContext) }()
	t.Cleanup(func() {
		cancelServe()
		_ = server.Close()
		<-done
	})

	otherOwner := owner + 1
	otherGroup := group + 1
	tests := []struct {
		name     string
		endpoint Endpoint
		accept   bool
	}{
		{name: "expected owner and group", endpoint: Endpoint{ExpectedServerUID: &owner, SocketGroupGID: &group}, accept: true},
		{name: "expected group only", endpoint: Endpoint{SocketGroupGID: &group}, accept: true},
		{name: "no expected group", endpoint: Endpoint{}},
		{name: "unexpected group", endpoint: Endpoint{SocketGroupGID: &otherGroup}},
		{name: "unexpected owner", endpoint: Endpoint{ExpectedServerUID: &otherOwner, SocketGroupGID: &group}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			endpoint := test.endpoint
			endpoint.Name, endpoint.SocketPath, endpoint.ExpectedServerPeer = Platformd, path, v1.ProtocolPeer_PROTOCOL_PEER_PLATFORMD
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			response, err := ControlRPCQuery(ctx, endpoint)
			if test.accept && (err != nil || response == nil) {
				t.Fatalf("ControlRPCQuery() response=%v error=%v", response, err)
			}
			if !test.accept && err == nil {
				t.Fatal("ControlRPCQuery() accepted the socket")
			}
		})
	}
}

func TestBuildProbeSnapshotsSocketExpectations(t *testing.T) {
	uid, gid := uint32(10), uint32(20)
	endpoints := testEndpoints()
	endpoints[1].ExpectedServerUID = &uid
	endpoints[1].SocketGroupGID = &gid
	var seen []Endpoint
	probe, err := BuildProbe(Config{
		Endpoints: endpoints,
		Timeout:   time.Second,
		Query: func(_ context.Context, endpoint Endpoint) (*v1.GetCapabilitiesResponse, error) {
			seen = append(seen, endpoint)
			return testCapabilitiesResponse(endpoint.Name), nil
		},
	})
	if err != nil {
		t.Fatalf("BuildProbe() error = %v", err)
	}
	uid, gid = 11, 21
	if result := probe.Run(context.Background()); result.Status != conformance.Pass {
		t.Fatalf("result = %+v, want PASS", result)
	}
	if len(seen) != 3 || seen[1].ExpectedServerUID == nil || *seen[1].ExpectedServerUID != 10 ||
		seen[1].SocketGroupGID == nil || *seen[1].SocketGroupGID != 20 ||
		seen[0].ExpectedServerUID != nil || seen[0].SocketGroupGID != nil {
		t.Fatalf("queried endpoints = %+v", seen)
	}
}
