//go:build linux

package wasitool

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func describe(t *testing.T, path string) artifact {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	h := sha256.New()
	if _, err = io.Copy(h, file); err != nil {
		t.Fatal(err)
	}
	return artifact{path, fmt.Sprintf("sha256:%x", h.Sum(nil))}
}
func save(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}
func writeRegistry(t *testing.T, reg registry) string {
	t.Helper()
	b, err := json.Marshal(reg)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "registry.json")
	save(t, p, b)
	return p
}

func TestPinUsesVerifiedImmutableModule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "module.wasm")
	data := []byte("\x00asm\x01\x00\x00\x00")
	save(t, path, data)
	a := describe(t, path)
	file, err := pinned(t.Context(), a, 1024, true)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	save(t, path, []byte("replaced"))
	result := make([]byte, len(data))
	if _, err = file.ReadAt(result, 0); err != nil || !bytes.Equal(result, data) {
		t.Fatalf("pinned content changed: %q, %v", result, err)
	}
	if _, err = file.WriteAt([]byte{0}, 0); err == nil {
		t.Fatal("sealed module accepted a write")
	}
	if _, err = pinned(t.Context(), a, 1024, true); err == nil {
		t.Fatal("accepted changed module digest")
	}
	if _, err = pinned(t.Context(), describe(t, path), 1024, true); err == nil {
		t.Fatal("accepted non-Wasm module")
	}
}

func TestRegistryAndWorkspaceAuthority(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "input")
	save(t, p, []byte("original"))
	a := describe(t, p)
	one := tool{Name: "format", Module: a, InputFile: "input", OutputFile: "result"}
	reg := registry{1, a, []tool{one}}
	registryPath := writeRegistry(t, reg)
	if _, _, err := loadRegistry(t.Context(), registryPath, "another", false); err == nil {
		t.Fatal("accepted unregistered command")
	}
	reg.Tools = append(reg.Tools, one)
	if _, _, err := loadRegistry(t.Context(), writeRegistry(t, reg), "format", false); err == nil {
		t.Fatal("accepted duplicate registration")
	}
	reg.Tools = reg.Tools[:1]
	reg.Tools[0].InputFile = "../input"
	if _, _, err := loadRegistry(t.Context(), writeRegistry(t, reg), "format", false); err == nil {
		t.Fatal("accepted traversal")
	}
	if err := os.Chmod(registryPath, 0666); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadRegistry(t.Context(), registryPath, "format", false); err == nil {
		t.Fatal("accepted writable registry")
	}
	root, err := openWorkspace(d)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err = os.Symlink(p, filepath.Join(d, "sym")); err != nil {
		t.Fatal(err)
	}
	if _, err = workspaceInput(t.Context(), root, "sym"); err == nil {
		t.Fatal("followed input symlink")
	}
	if err = os.Link(p, filepath.Join(d, "hard")); err != nil {
		t.Fatal(err)
	}
	if _, err = workspaceInput(t.Context(), root, "hard"); err == nil {
		t.Fatal("accepted hardlinked input")
	}
	if err = publish(context.Background(), root, "sym", strings.NewReader("new")); err != nil {
		t.Fatal(err)
	}
	untouched, err := os.ReadFile(p)
	if err != nil || string(untouched) != "original" {
		t.Fatalf("output followed symlink: %q %v", untouched, err)
	}
}

// readFunc controls the point at which cancellation meets an in-flight read.
type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }

func TestCancellationDuringFileCopyKeepsExistingWorkspaceOutput(t *testing.T) {
	dir := t.TempDir()
	save(t, filepath.Join(dir, "result"), []byte("previous"))
	root, err := openWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	cause := errors.New("workspace lease revoked")
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	reads := 0
	input := readFunc(func(p []byte) (int, error) {
		reads++
		switch reads {
		case 1:
			return copy(p, "staged"), nil
		case 2:
			cancel(cause)
			return copy(p, "discard"), nil
		default:
			t.Fatal("copy continued after cancellation")
			return 0, io.EOF
		}
	})
	if err := publish(ctx, root, "result", input); !errors.Is(err, cause) {
		t.Fatalf("publish error = %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "result"))
	if err != nil || string(got) != "previous" {
		t.Fatalf("workspace output = %q, %v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || reads != 2 {
		t.Fatalf("staging state after cancellation: %v, %v (reads=%d)", entries, err, reads)
	}
}

func TestInstalledRegistryRequiresProtectedDirectories(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(root, "config")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatal(err)
	}
	save(t, filepath.Join(parent, "tools.json"), []byte("{}"))
	open := func(path string) error {
		f, _, err := openImageRegistry(t.Context(), root, path, uint32(os.Geteuid()))
		if f != nil {
			f.Close()
		}
		return err
	}
	if err := open("config/tools.json"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(parent, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := open("alias/tools.json"); err == nil {
		t.Fatal("followed registry directory symlink")
	}
	if err := os.Chmod(parent, 0770); err != nil {
		t.Fatal(err)
	}
	if err := open("config/tools.json"); err == nil {
		t.Fatal("accepted group-writable registry parent")
	}
}

func TestOutputBudgetIsShared(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	c := &capture{remaining: 4, cancel: cancel}
	out, diag := &captureStream{c: c}, &captureStream{c: c}
	if _, err := out.Write([]byte("123")); err != nil {
		t.Fatal(err)
	}
	if _, err := diag.Write([]byte("45")); err == nil || ctx.Err() == nil {
		t.Fatal("combined output did not cancel runtime")
	}
}

func TestWasmtimeQualification(t *testing.T) {
	runtime := os.Getenv("CIRCULUSD_TEST_WASMTIME")
	if runtime == "" {
		t.Skip("CIRCULUSD_TEST_WASMTIME points to the Wasmtime CLI for real guest qualification")
	}
	d := t.TempDir()
	module := filepath.Join(d, "transform.wasm")
	build := exec.Command("go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", module, "./testdata/transform")
	build.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build WASI fixture: %v: %s", err, out)
	}
	a := describe(t, module)
	profile := writeRegistry(t, registry{1, describe(t, runtime), []tool{{Name: "format", Module: a, Stdin: true}, {Name: "convert", Module: a, InputFile: "source", OutputFile: "result"}}})
	save(t, filepath.Join(d, "source"), []byte("workspace"))
	run := func(name, input string, args ...string) (int, string, string, error) {
		var out, diag bytes.Buffer
		code, err := Run(context.Background(), profile, name, d, false, args, io.NopCloser(strings.NewReader(input)), &out, &diag)
		return code, out.String(), diag.String(), err
	}
	code, out, diag, err := run("format", "stdin", "--dir", d)
	if err != nil || code != 0 || out != "STDIN" || diag != "formatted\n" {
		t.Fatalf("stdin and guest argument boundary: %d, %q, %q, %v", code, out, diag, err)
	}
	code, out, diag, err = run("convert", "ignored")
	if err != nil || code != 0 || out != "" || diag != "formatted\n" {
		t.Fatalf("workspace conversion: %d, %q, %q, %v", code, out, diag, err)
	}
	code, _, _, err = run("convert", "", "reject")
	if err != nil || code != 7 {
		t.Fatalf("guest status: %d, %v", code, err)
	}
	got, err := os.ReadFile(filepath.Join(d, "result"))
	if err != nil || string(got) != "WORKSPACE" {
		t.Fatalf("failed invocation changed published result: %q, %v", got, err)
	}
	code, _, diag, err = run("format", "", "spin")
	if err != nil || code == 0 || !strings.Contains(strings.ToLower(diag), "fuel") {
		t.Fatalf("loop failed to exhaust fuel: %d, %q, %v", code, diag, err)
	}
	code, _, _, err = run("convert", "", "flood")
	if code != Failure || err == nil || !strings.Contains(err.Error(), "output limit") {
		t.Fatalf("excess output: %d, %v", code, err)
	}
}
