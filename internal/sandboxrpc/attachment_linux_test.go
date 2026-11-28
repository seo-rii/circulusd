//go:build linux

package sandboxrpc

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	v1connect "github.com/hancomac/circulusd/api/generated/circulus/v1alpha/circulusv1alphaconnect"
	"github.com/hancomac/circulusd/internal/sandboxd"
)

// A client that stops draining its attachment pauses the process output
// instead of being disconnected: once the client drains, it receives every
// byte and the exit on the same stream.
func TestSandboxWireAttachmentPausesOutputUntilClientDrains(t *testing.T) {
	t.Parallel()
	writeEntered := make(chan struct{})
	releaseWrite := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseWrite) }) }
	defer release()
	var gateOnce sync.Once
	runner := sandboxd.NewFakeRunner()
	server, client := startTestTransportWithRunner(t, runner, func(server *Server) {
		handler := server.httpServer.Handler
		server.httpServer.Handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.URL.Path == v1connect.SandboxProcessServiceAttachProcedure {
				writer = &pausedAttachmentWriter{
					ResponseWriter: writer, ctx: request.Context(),
					once: &gateOnce, entered: writeEntered, release: releaseWrite,
				}
			}
			handler.ServeHTTP(writer, request)
		})
	})
	defer server.Close()
	defer client.Close()
	spawned, err := client.Spawn(context.Background(), validSpawnRequest("backpressure-spawn", "backpressure-invocation"))
	if err != nil {
		t.Fatal(err)
	}
	process := nextFakeProcess(t, runner)
	defer process.Complete(sandboxd.RunResult{ExitCode: 0})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	type attachResult struct {
		stream *ProcessEventStream
		err    error
	}
	attached := make(chan attachResult, 1)
	go func() {
		stream, err := client.Attach(ctx, &v1.AttachProcessRequest{
			Meta: idempotentMeta("backpressure-attach"), Process: spawned.GetProcess(),
		})
		attached <- attachResult{stream: stream, err: err}
	}()
	select {
	case <-writeEntered:
	case <-ctx.Done():
		t.Fatal("attachment did not reach the paused response writer")
	}
	// The server has consumed the started event and cannot drain any more
	// events until released. Sixty-four separate writes exceed its buffered
	// slots, so the supervisor must stop reading the process output.
	const writes = 64
	emitted := make(chan error, 1)
	go func() {
		for range writes {
			if err := process.EmitStdout([]byte("x")); err != nil {
				emitted <- err
				return
			}
		}
		emitted <- nil
	}()
	select {
	case err := <-emitted:
		t.Fatalf("output was consumed while the client could not drain (error %v)", err)
	case <-time.After(200 * time.Millisecond):
	}
	release()
	if err := <-emitted; err != nil {
		t.Fatal(err)
	}
	process.Complete(sandboxd.RunResult{ExitCode: 0})
	var stream *ProcessEventStream
	select {
	case result := <-attached:
		if result.err != nil {
			t.Fatal(result.err)
		}
		stream = result.stream
	case <-ctx.Done():
		t.Fatal("attachment did not return after releasing its response writer")
	}
	defer stream.Close()
	outputBytes := 0
	exited := false
	for stream.Receive() {
		event := stream.Msg()
		outputBytes += len(event.GetStdout().GetData())
		exited = exited || event.GetExit() != nil
	}
	if err := stream.Err(); err != nil || !exited || outputBytes != writes {
		t.Fatalf("attachment = (error %v, exited %t, output bytes %d), want successful complete output", err, exited, outputBytes)
	}
}

type pausedAttachmentWriter struct {
	http.ResponseWriter
	ctx     context.Context
	once    *sync.Once
	entered chan struct{}
	release <-chan struct{}
}

func (writer *pausedAttachmentWriter) Write(data []byte) (int, error) {
	writer.once.Do(func() {
		close(writer.entered)
		select {
		case <-writer.release:
		case <-writer.ctx.Done():
		}
	})
	return writer.ResponseWriter.Write(data)
}

func (writer *pausedAttachmentWriter) Flush() {
	_ = http.NewResponseController(writer.ResponseWriter).Flush()
}

func (writer *pausedAttachmentWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}
