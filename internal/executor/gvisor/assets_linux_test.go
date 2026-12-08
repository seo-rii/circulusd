//go:build linux

package gvisor

import (
	"archive/tar"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sandboxd"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
	"github.com/hancomac/circulusd/internal/workspace/materialized"
)

func writeTar(t *testing.T, f string, headers []tar.Header) {
	t.Helper()
	out, err := os.Create(f)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(out)
	for _, h := range headers {
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRootfsExtractionValidatesPathsAndEntryTypes(t *testing.T) {
	for _, h := range []tar.Header{{Name: "../outside", Typeflag: tar.TypeReg}, {Name: "/bin/tool", Typeflag: tar.TypeReg}, {Name: "link", Typeflag: tar.TypeSymlink, Linkname: "../outside"}, {Name: "pipe", Typeflag: tar.TypeFifo}, {Name: "hard", Typeflag: tar.TypeLink, Linkname: "bin/tool"}} {
		t.Run(h.Name, func(t *testing.T) {
			dir := t.TempDir()
			f := filepath.Join(dir, "fs.tar")
			writeTar(t, f, []tar.Header{h})
			if _, err := archive(t.Context(), f, t.TempDir()); err == nil {
				t.Fatal("unsafe rootfs entry accepted")
			}
		})
	}
}

func TestLaunchRejectsWrongPinsScopeManifestAndWorkingDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("rootless launch requires a non-root service account")
	}
	base := t.TempDir()
	for _, dir := range []string{"bin", "bin/gvisor-bin", "workspace", "runtime"} {
		if err := os.Mkdir(filepath.Join(base, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	runsc := filepath.Join(base, "bin", "runsc")
	helper := filepath.Join(base, "bin", "gvisor-bin", "sentry")
	image := filepath.Join(base, "image.tar")
	for _, f := range []string{runsc, helper} {
		if err := os.WriteFile(f, []byte("pinned"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeTar(t, image, []tar.Header{{Name: "bin", Typeflag: tar.TypeDir}, {Name: "bin/busybox", Typeflag: tar.TypeReg, Mode: 0555}, {Name: "dev", Typeflag: tar.TypeDir}, {Name: "proc", Typeflag: tar.TypeDir}, {Name: "tmp", Typeflag: tar.TypeDir}, {Name: "workspace", Typeflag: tar.TypeDir}})
	commands := map[string]string{"tool": "/bin/busybox"}
	id, err := identity.New(identity.EnvironmentRevision)
	if err != nil {
		t.Fatal(err)
	}
	revision, err := PrepareRevision(t.Context(), id, runsc, image, "/proc/self/exe", commands)
	if err != nil {
		t.Fatal(err)
	}
	profile := Config{SandboxID: "sandbox", Generation: 4, Workspace: filepath.Join(base, "workspace"), RuntimeDirectory: filepath.Join(base, "runtime"), RunscPath: runsc, RootfsTar: image, Revision: revision, Binding: sandboxrpc.WorkspaceScope{TenantID: "tenant", UserID: "user", SessionID: "session", WorkspaceID: "workspace", ProjectionGeneration: 3, AuthorizationGeneration: 1, Access: "read-only"}, MaximumProcesses: 1}
	profile.WorkspaceLimits = materialized.Limits{MaxEntries: 128, MaxTotalBytes: 1 << 20, MaxFileBytes: 1 << 20}
	scan, err := materialized.Scan(t.Context(), profile.Workspace, profile.WorkspaceLimits)
	if err != nil {
		t.Fatal(err)
	}
	profile.WorkspaceDigest = scan.RootDigest()
	authority := sandboxd.LaunchAuthority{SandboxID: "sandbox", Generation: 4}
	if err := profile.ValidateControlPaths(filepath.Join(profile.Workspace, "control.sock")); err == nil {
		t.Fatal("private control socket exposed")
	}
	start := func(p Config, c map[string]string, auth sandboxd.LaunchAuthority, digest string) (*Runner, error) {
		return NewRunner(t.Context(), p, c, auth, digest)
	}
	r, err := start(profile, commands, authority, revision.Digest)
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []sandboxd.RunSpec{{ExecutablePath: "/bin/other", WorkingDirectory: "/workspace"}, {ExecutablePath: "/bin/busybox", WorkingDirectory: "/workspace/../host"}} {
		if _, err := r.Start(context.Background(), spec); err == nil {
			t.Fatal("untrusted invocation accepted")
		}
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = start(profile, commands, authority, "sha256:"+strings.Repeat("2", 64)); err == nil {
		t.Fatal("mismatched approved environment accepted")
	}
	if _, err = start(profile, map[string]string{"tool": "/other"}, authority, revision.Digest); err == nil {
		t.Fatal("modified allowlist accepted")
	}
	if _, err = start(profile, commands, sandboxd.LaunchAuthority{SandboxID: "other", Generation: 4}, revision.Digest); err == nil {
		t.Fatal("reused launch authority accepted")
	}
	changed := profile
	changed.WorkspaceDigest = "sha256:" + strings.Repeat("0", 64)
	if _, err := start(changed, commands, authority, revision.Digest); err == nil {
		t.Fatal("unapproved workspace projection accepted")
	}
	if err := os.WriteFile(helper, []byte("replaced"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = start(profile, commands, authority, revision.Digest); err == nil {
		t.Fatal("modified runtime sidecar accepted")
	}
	entries, err := os.ReadDir(profile.RuntimeDirectory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed staging leaked assets: %v %v", entries, err)
	}
}
