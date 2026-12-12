//go:build linux && kata_live

package kata

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/privatefile"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
	"github.com/hancomac/circulusd/internal/strictjson"
)

// TestLiveKata boots one disposable Pod in the explicitly supplied test namespace.
func TestLiveKata(t *testing.T) {
	path := os.Getenv("CIRCULUSD_KATA_TEST_PROFILE")
	if path == "" {
		t.Fatal("set CIRCULUSD_KATA_TEST_PROFILE to a private, read-only emptyDir qualification profile")
	}
	data, err := privatefile.ReadOwned(path, 32<<10)
	if err != nil {
		t.Fatal(err)
	}
	var p Profile
	if err := strictjson.Decode(data, &p); err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if !p.ReadOnly || p.WorkspaceClaim != "" {
		t.Fatal("the qualification requires a disposable read-only emptyDir")
	}
	directory, err := os.MkdirTemp("/tmp", "kata-live-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	id, err := identity.New(identity.Sandbox)
	if err != nil {
		t.Fatal(err)
	}
	r := Request{SandboxID: id.String(), Generation: 1, SocketPath: filepath.Join(directory, "guest.sock"), Nonce: make([]byte, 32)}
	rand.Read(r.Nonce)
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Minute)
	defer stop()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- Run(ctx, p, r, func() { close(ready) }) }()
	select {
	case err := <-done:
		t.Fatalf("Kata ended before readiness: %v", err)
	case <-ready:
	}
	defer func() {
		stop()
		// A joined error may contain both cancellation and a failed Pod deletion.
		if err := <-done; err != nil && err != context.Canceled {
			t.Errorf("Kata teardown failed: %v", err)
		}
	}()
	client, err := sandboxrpc.NewClient(sandboxrpc.ClientConfig{SocketPath: r.SocketPath, ServerUID: uint32(os.Geteuid()), SandboxID: []byte(r.SandboxID), SandboxGeneration: r.Generation, OneTimeNonce: r.Nonce})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	digest, err := hex.DecodeString(strings.TrimPrefix(p.EnvironmentDigest, "sha256:"))
	if err != nil {
		t.Fatal(err)
	}
	const check = `set -eu
test "$(id -u)" = 1000
test "$(id -g)" = 1000
test ! -w /run/circulusd/kata
if ( : > /workspace/kata-qualification ) 2>/dev/null; then exit 1; fi
printf 'kata-stdout'
printf 'kata-stderr' >&2
exit 7`
	request := qualificationSpawn(r, p.Binding, digest, uint64(p.ProtectionExpiresAtUnixMS))
	request.Executable = "sh"
	request.Arguments = []string{"-c", check}
	request.StdinMode = v1.StdinMode_STDIN_MODE_CLOSED
	spawn, err := client.Spawn(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := client.Attach(ctx, &v1.AttachProcessRequest{Meta: meta(8), Process: spawn.Process})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	var stdout, stderr bytes.Buffer
	for stream.Receive() {
		event := stream.Msg()
		stdout.Write(event.GetStdout().GetData())
		stderr.Write(event.GetStderr().GetData())
		if stdout.Len()+stderr.Len() > 4096 {
			t.Fatal("guest exceeded qualification output budget")
		}
		if exit := event.GetExit(); exit != nil {
			if exit.GetState() != v1.ProcessLifecycleState_PROCESS_LIFECYCLE_STATE_EXITED || exit.GetExitCode() != 7 || exit.GetCancelled() || exit.GetTimedOut() || stdout.String() != "kata-stdout" || stderr.String() != "kata-stderr" {
				t.Fatalf("Kata guest checks failed (exit %d)", exit.GetExitCode())
			}
			return
		}
	}
	t.Fatalf("guest stream ended before exit: %v", stream.Err())
}
