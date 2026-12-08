//go:build linux

package kata

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sandboxd"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 4 && strings.HasPrefix(os.Args[1], "--kubeconfig=") {
		root := strings.TrimPrefix(os.Args[1], "--kubeconfig=")
		if err := fakeKubectl(root, os.Args[4:]); err != nil {
			os.Exit(2)
		}
		return
	}
	os.Exit(m.Run())
}

// This exercises the CLI transport without cluster credentials. No fixture
// implements a VM; the guest endpoint is a real authenticated sandboxrpc server.
func fakeKubectl(dir string, args []string) error {
	write := func(v any) error { return json.NewEncoder(os.Stdout).Encode(v) }
	bad := errors.New("unexpected fake API call")
	switch args[0] {
	case "create":
		var data object
		if err := json.NewDecoder(os.Stdin).Decode(&data); err != nil {
			return err
		}
		m := data["metadata"].(object)
		m["uid"] = "pod-uid"
		data["spec"].(object)["nodeName"] = "fixture-node"
		data["status"] = object{"phase": "Running"}
		if err := os.WriteFile(filepath.Join(dir, "pod"), asJSON(data), 0600); err != nil {
			return err
		}
		return write(data)
	case "get":
		switch args[1] {
		case "runtimeclass.node.k8s.io":
			if _, err := os.Stat(filepath.Join(dir, "wrong-class")); err == nil {
				return write(object{"metadata": object{"name": "private-kata", "uid": "class-uid"}, "handler": "runc"})
			}
			return write(object{"metadata": object{"uid": "class-uid", "name": "private-kata"}, "handler": "kata-qemu"})
		case "node":
			return write(object{"metadata": object{"labels": object{nodeLabel: "approved"}}})
		case "networkpolicies.networking.k8s.io":
			if _, err := os.Stat(filepath.Join(dir, "allow-egress")); err == nil {
				return write(object{"items": []object{{"spec": object{"podSelector": object{}, "policyTypes": []string{"Ingress", "Egress"}, "egress": []object{{}}}}}})
			}
			return write(object{"items": []object{{"spec": object{"podSelector": object{}, "policyTypes": []string{"Ingress", "Egress"}}}}})
		case "pod":
			b, err := os.ReadFile(filepath.Join(dir, "pod"))
			if os.IsNotExist(err) {
				return nil
			}
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(b)
			return err
		}
	case "exec":
		if args[len(args)-1] != "pod-uid" {
			return bad
		}
		switch args[len(args)-3] {
		case initialize:
			b, err := io.ReadAll(os.Stdin)
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dir, "nonce"), b, 0600)
		case relay:
			socket, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(dir, "guest.sock"), Net: "unix"})
			if err != nil {
				return err
			}
			defer socket.Close()
			go func() { io.Copy(socket, os.Stdin); socket.CloseWrite() }()
			_, err = io.Copy(os.Stdout, socket)
			return err
		}
	case "delete":
		var v struct{ Preconditions struct{ UID string } }
		if err := json.NewDecoder(os.Stdin).Decode(&v); err != nil || v.Preconditions.UID != "pod-uid" {
			return bad
		}
		return os.Remove(filepath.Join(dir, "pod"))
	}
	return bad
}

func profile(t *testing.T, dir string) Profile {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	d := "sha256:" + strings.Repeat("a", 64)
	return Profile{Kubectl: binary, Kubeconfig: dir, Context: "example", Namespace: "tools", RuntimeClass: "private-kata", RuntimeClassUID: "class-uid", Handler: "kata-qemu", NodePool: "approved", Image: "registry.local/circulusd/sandbox@" + d, EnvironmentDigest: d, ResourceDigest: d, NetworkDigest: d, EffectivePolicyDigest: d, MaxSeconds: 60}
}

func TestAuthenticatedControlAndPodCleanup(t *testing.T) {
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	dir, err := os.MkdirTemp("", "kata-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	p := profile(t, dir)
	id, err := identity.New(identity.Sandbox)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{SandboxID: id.String(), Generation: 2, SocketPath: filepath.Join(dir, "control.sock"), Nonce: bytes.Repeat([]byte{5}, 32)}
	runner := sandboxd.NewFakeRunner()
	sup, err := sandboxd.NewSupervisor(sandboxd.Config{Authority: sandboxd.LaunchAuthority{SandboxID: req.SandboxID, Generation: 2}, WorkspaceRoot: dir, Commands: map[string]string{"echo": "/bin/echo"}, Runner: runner, ReplayLimitBytes: 1 << 20, ReplayLimitEvents: 128, SubscriberBuffer: 16, ReadChunkBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	server, err := sandboxrpc.ListenServer(sandboxrpc.ServerConfig{SocketPath: filepath.Join(dir, "guest.sock"), AllowedClientUIDs: []uint32{uint32(os.Geteuid())}, SandboxID: []byte(req.SandboxID), SandboxGeneration: 2, Backend: v1.ExecutionBackend_EXECUTION_BACKEND_KATA, ExecutionEnvironmentDigest: bytes.Repeat([]byte{0xaa}, 32), OneTimeNonce: req.Nonce, Supervisor: sup})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	defer server.Close()
	go func() { _ = server.Serve(ctx) }()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- Run(ctx, p, req, func() { close(ready) }) }()
	select {
	case err := <-done:
		t.Fatalf("launch: %v", err)
	case <-ready:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	client, err := sandboxrpc.NewClient(sandboxrpc.ClientConfig{SocketPath: req.SocketPath, ServerUID: uint32(os.Geteuid()), SandboxID: []byte(req.SandboxID), SandboxGeneration: 2, OneTimeNonce: req.Nonce})
	if err != nil {
		t.Fatal(err)
	}
	if err = client.Ready(ctx); err != nil {
		t.Fatalf("sandboxrpc handshake: %v", err)
	}
	testGuestProcess(t, ctx, req, client, runner)
	_ = client.Close()
	cancel()
	if err = <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "nonce")); err != nil || !bytes.Equal(b, req.Nonce) {
		t.Fatalf("nonce transfer failed: %v", err)
	}
	for _, path := range []string{req.SocketPath, filepath.Join(dir, "pod")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("retained %s: %v", path, err)
		}
	}
}

func TestRefusesMutatedAdmission(t *testing.T) {
	p := profile(t, t.TempDir())
	raw := asJSON(pod(p, Request{}, "fixture", "launch"))
	for _, tc := range []struct {
		name   string
		change func(object)
	}{
		{"registry-pull", func(v object) {
			cs := v["spec"].(object)["containers"].([]any)
			cs[0].(object)["imagePullPolicy"] = "Always"
		}},
		{"fallback", func(v object) { v["spec"].(object)["runtimeClassName"] = "runc" }},
		{"host-network", func(v object) { v["spec"].(object)["hostNetwork"] = true }},
		{"sidecar", func(v object) {
			s := v["spec"].(object)
			s["containers"] = append(s["containers"].([]any), object{"name": "sidecar"})
		}},
		{"token", func(v object) { v["spec"].(object)["automountServiceAccountToken"] = true }},
		{"privileged-mount", func(v object) {
			s := v["spec"].(object)
			s["volumes"] = append(s["volumes"].([]any), object{"hostPath": object{"path": "/"}})
		}},
		{"annotation", func(v object) {
			v["metadata"].(object)["annotations"] = object{"io.katacontainers.config.hypervisor.kernel": "other"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want, got object
			_ = json.Unmarshal(raw, &want)
			_ = json.Unmarshal(raw, &got)
			tc.change(got)
			if verifyPod(got, want) == nil {
				t.Fatal("accepted mutation")
			}
		})
	}
	p.Handler = "runc"
	if p.Validate() == nil {
		t.Fatal("accepted non-Kata handler")
	}
}

func TestRejectUnsafeClusterBeforePodCreation(t *testing.T) {
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	for _, bad := range []string{"wrong-class", "allow-egress"} {
		t.Run(bad, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "kata-reject-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			if err = os.WriteFile(filepath.Join(dir, bad), nil, 0600); err != nil {
				t.Fatal(err)
			}
			id, err := identity.New(identity.Sandbox)
			if err != nil {
				t.Fatal(err)
			}
			err = Run(t.Context(), profile(t, dir), Request{SandboxID: id.String(), Generation: 1, SocketPath: filepath.Join(dir, "control.sock"), Nonce: make([]byte, 32)}, nil)
			if err == nil {
				t.Fatal("unsafe cluster admitted")
			}
			if _, err = os.Stat(filepath.Join(dir, "pod")); !os.IsNotExist(err) {
				t.Fatalf("found Pod after refusal: %v", err)
			}
			if _, err = os.Stat(filepath.Join(dir, "nonce")); !os.IsNotExist(err) {
				t.Fatalf("guest received nonce after refusal: %v", err)
			}
		})
	}
}

// Qualification permits belong exclusively to a disposable test guest. The
// production launcher only relays RPCs issued by the executor and Workspace.
func qualificationSpawn(req Request, environment []byte) *v1.SpawnProcessRequest {
	id := func(s string) *v1.OpaqueId { return &v1.OpaqueId{Value: []byte(s)} }
	digest := func(b byte) *v1.Digest {
		return &v1.Digest{Algorithm: v1.DigestAlgorithm_DIGEST_ALGORITHM_SHA256, Value: bytes.Repeat([]byte{b}, 32)}
	}
	now := time.Now()
	expires := uint64(now.Add(time.Minute).UnixMilli())
	d := &v1.DispatchPermit{Value: meta(1).IdempotencyKey, TenantId: id("tenant"), UserId: id("user"), SessionId: id("session"), TurnId: id("turn"), EffectId: id("effect"), InvocationId: id("invocation"), RequestDigest: digest(1), Service: v1.EffectService_EFFECT_SERVICE_EXECUTOR, Operation: "executor.run", ReplayPolicy: v1.ReplayPolicy_REPLAY_POLICY_NEVER, DispatchAttempt: 1, TurnLeaseGeneration: 1, PlacementGeneration: 1, SandboxGeneration: req.Generation, AuthorizationGeneration: 1, DeadlineUnixMs: expires}
	handle := &v1.SandboxHandle{SandboxId: id(req.SandboxID), Generation: req.Generation, Backend: v1.ExecutionBackend_EXECUTION_BACKEND_KATA, ExecutionEnvironmentDigest: &v1.Digest{Algorithm: v1.DigestAlgorithm_DIGEST_ALGORITHM_SHA256, Value: environment}}
	w := &v1.WorkspaceProtectionPermit{Value: meta(2).IdempotencyKey, TenantId: d.TenantId, UserId: d.UserId, WorkspaceId: id("workspace"), SessionId: d.SessionId, EffectId: d.EffectId, InvocationId: d.InvocationId, RequestDigest: d.RequestDigest, SandboxId: handle.SandboxId, Backend: handle.Backend, AccessMode: v1.WorkspaceAccessMode_WORKSPACE_ACCESS_MODE_READ_ONLY, DispatchAttempt: 1, TurnLeaseGeneration: 1, PlacementGeneration: 1, SandboxGeneration: req.Generation, ProjectionGeneration: 1, AuthorizationGeneration: 1, IssuedAtUnixMs: uint64(now.Add(-time.Second).UnixMilli()), ExpiresAtUnixMs: expires, MaximumHoldDeadlineUnixMs: expires}
	return &v1.SpawnProcessRequest{Meta: meta(3), DispatchPermit: d, WorkspaceProtection: w, Sandbox: handle, InvocationId: d.InvocationId, RequestDigest: d.RequestDigest, Executable: "echo", TimeoutMs: 15000, OutputLimitBytes: 4096, StdinMode: v1.StdinMode_STDIN_MODE_STREAM}
}

func meta(b byte) *v1.RpcRequestMeta {
	return &v1.RpcRequestMeta{IdempotencyKey: bytes.Repeat([]byte{b}, 16)}
}

func testGuestProcess(t *testing.T, ctx context.Context, req Request, client *sandboxrpc.Client, runner *sandboxd.FakeRunner) {
	t.Helper()
	spawn, err := client.Spawn(ctx, qualificationSpawn(req, bytes.Repeat([]byte{0xaa}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	var process *sandboxd.FakeProcess
	select {
	case process = <-runner.Started():
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, err = client.WriteStdin(ctx, &v1.WriteStdinRequest{Meta: meta(4), Process: spawn.Process, ChunkSequence: 1, Data: []byte("input")}); err != nil {
		t.Fatal(err)
	}
	if _, err = client.CloseStdin(ctx, &v1.CloseStdinRequest{Meta: meta(5), Process: spawn.Process}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(process.StdinBytes(), []byte("input")) {
		t.Fatal("stdin did not reach guest process")
	}
	if err = process.EmitStdout([]byte("output")); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Cancel(ctx, &v1.CancelProcessRequest{Meta: meta(6), Process: spawn.Process, Reason: "test cancellation"}); err != nil {
		t.Fatal(err)
	}
	wait, err := client.Wait(ctx, &v1.WaitProcessRequest{Meta: meta(7), Process: spawn.Process})
	if err != nil || !wait.GetResult().GetCancelled() {
		t.Fatalf("Wait after cancellation: %v", err)
	}
	stream, err := client.Attach(ctx, &v1.AttachProcessRequest{Meta: meta(8), Process: spawn.Process})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	var output bytes.Buffer
	for stream.Receive() {
		output.Write(stream.Msg().GetStdout().GetData())
	}
	if stream.Err() != nil || output.String() != "output" {
		t.Fatalf("guest output %q: %v", output.String(), stream.Err())
	}
}
