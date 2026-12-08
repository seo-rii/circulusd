//go:build linux

package gvisor

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sandboxd"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
	"github.com/hancomac/circulusd/internal/workspace/materialized"
)

// TestLive uses an operator-supplied runsc installation and a tar image with a
// static /bin/busybox. Tests never download or install them.
func TestLive(t *testing.T) {
	runsc, image := os.Getenv("CIRCULUSD_GVISOR_RUNSC"), os.Getenv("CIRCULUSD_GVISOR_ROOTFS")
	if runsc == "" && image == "" {
		t.Skip("set CIRCULUSD_GVISOR_RUNSC and CIRCULUSD_GVISOR_ROOTFS to qualify real gVisor")
	}
	dir, err := os.MkdirTemp("/tmp", "gv-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	workspace, stage := filepath.Join(dir, "w"), filepath.Join(dir, "r")
	for _, p := range []string{workspace, stage} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	hostOnly := filepath.Join(dir, "host-only")
	if err := os.WriteFile(hostOnly, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	commands := map[string]string{"tool": "/bin/busybox"}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	id, err := identity.New(identity.EnvironmentRevision)
	if err != nil {
		t.Fatal(err)
	}
	revision, err := PrepareRevision(ctx, id, runsc, image, "/proc/self/exe", commands)
	if err != nil {
		t.Fatal(err)
	}
	environment := revision.Digest
	config := Config{RunscPath: runsc, RuntimeDirectory: stage, RootfsTar: image, Workspace: workspace, Revision: revision, MaximumProcesses: 1, SandboxID: "live-guest", Generation: 1}
	for _, access := range []string{"read-write", "read-only"} {
		t.Run(access, func(t *testing.T) {
			config.Binding = sandboxrpc.WorkspaceScope{TenantID: "tenant", UserID: "user", SessionID: "session", WorkspaceID: "workspace", ProjectionGeneration: 1, AuthorizationGeneration: 1, Access: access}
			if access == "read-write" {
				config.Binding.LeaseID = "lease"
				config.Binding.LeaseGeneration = 1
			}
			config.WorkspaceLimits = materialized.Limits{MaxEntries: 128, MaxTotalBytes: 1 << 20, MaxFileBytes: 1 << 20}
			scan, err := materialized.Scan(t.Context(), config.Workspace, config.WorkspaceLimits)
			if err != nil {
				t.Fatal(err)
			}
			config.WorkspaceDigest = scan.RootDigest()
			r, err := NewRunner(ctx, config, commands, sandboxd.LaunchAuthority{SandboxID: config.SandboxID, Generation: config.Generation}, environment)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := r.Close(); err != nil {
					t.Error(err)
				}
			})
			spec := sandboxd.RunSpec{ExecutablePath: "/bin/busybox", WorkingDirectory: "/workspace", StdinMode: sandboxd.StdinStream}
			script := `set -eu
test ! -e "$1"
if (echo x > /forbidden) 2>/dev/null; then exit 21; fi
test "$(/bin/busybox ls /sys/class/net 2>/dev/null || true)" != "eth0"
if /bin/busybox grep -q 'eth0:' /proc/net/dev; then exit 22; fi
read value
echo "out:$value"
echo stderr >&2
`
			if access == "read-write" {
				script += "echo proof > /workspace/result\n"
			} else {
				script += "if (echo write > /workspace/result) 2>/dev/null; then exit 23; fi\n"
			}
			script += "exit 7"
			spec.Arguments = []string{"sh", "-c", script, "tool", hostOnly}
			p, err := r.Start(ctx, spec)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = p.Stdin().WriteContext(ctx, []byte("input\n")); err != nil {
				t.Fatal(err)
			}
			_ = p.Stdin().Close()
			stdout := capture(p.Stdout())
			stderr := capture(p.Stderr())
			result := p.Wait()
			p.Release()
			out, diag := <-stdout, <-stderr
			if result.ExitCode != 7 || result.Error != "" || out != "out:input\n" || !strings.Contains(diag, "stderr") {
				t.Fatalf("result=%+v stdout=%q stderr=%q", result, out, diag)
			}
			data, err := os.ReadFile(filepath.Join(workspace, "result"))
			if err != nil || string(data) != "proof\n" {
				t.Fatalf("workspace file = %q, %v", data, err)
			}
			if access == "read-write" {
				spec.Arguments = []string{"sh", "-c", "/bin/busybox setsid /bin/busybox sleep 15 & echo ready; wait"}
				p, err = r.Start(ctx, spec)
				if err != nil {
					t.Fatal(err)
				}
				errOut := capture(p.Stderr())
				line := make([]byte, 6)
				n, readErr := io.ReadFull(p.Stdout(), line)
				if readErr != nil || string(line[:n]) != "ready\n" {
					t.Fatalf("start failed %v", readErr)
				}
				if _, err = r.Start(ctx, spec); err == nil {
					t.Fatal("live capacity limit ignored")
				}
				if err = p.SignalGroup(sandboxd.SignalCancel); err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				result = p.Wait()
				p.Release()
				p.Stdout().Close()
				if result.ExitCode == 0 || time.Since(start) > 5*time.Second {
					t.Fatalf("cancel result=%+v diagnostics=%s", result, <-errOut)
				}
				<-errOut
			}
		})
	}
}

func capture(r io.ReadCloser) <-chan string {
	done := make(chan string, 1)
	go func() {
		defer r.Close()
		bytes, err := io.ReadAll(r)
		if err != nil {
			done <- fmt.Sprintf("read error %v", err)
		} else {
			done <- string(bytes)
		}
	}()
	return done
}
