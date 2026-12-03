//go:build linux

package controlrpc

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	crossUIDHelperEnvironment = "CONTROLRPC_CROSS_UID_HELPER"
	crossUIDSocketEnvironment = "CONTROLRPC_CROSS_UID_SOCKET"
	crossUIDServerEnvironment = "CONTROLRPC_CROSS_UID_SERVER_UID"
	crossUIDGroupEnvironment  = "CONTROLRPC_CROSS_UID_GROUP"
)

// TestCrossUIDClientHelper is the client half of the privileged cross-UID
// test. It does nothing unless the parent test runs it as another UID.
func TestCrossUIDClientHelper(t *testing.T) {
	if os.Getenv(crossUIDHelperEnvironment) != "1" {
		t.Skip("helper process for TestCrossUIDPeerUsesGroupAccessibleControlSocket")
	}
	config := ClientConfig{SocketPath: os.Getenv(crossUIDSocketEnvironment)}
	for _, setting := range []struct {
		name   string
		target **uint32
	}{
		{name: crossUIDServerEnvironment, target: &config.ExpectedServerUID},
		{name: crossUIDGroupEnvironment, target: &config.SocketGroupGID},
	} {
		raw, ok := os.LookupEnv(setting.name)
		if !ok {
			continue
		}
		parsed, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			fmt.Fprintf(os.Stdout, "config-error: %v\n", err)
			os.Exit(2)
		}
		value := uint32(parsed)
		*setting.target = &value
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := NewClient(config)
	if err != nil {
		fmt.Fprintf(os.Stdout, "client-error: %v\n", err)
		os.Exit(3)
	}
	defer client.Close()
	if _, err := client.GetCapabilities(ctx); err != nil {
		fmt.Fprintf(os.Stdout, "call-error: %v\n", err)
		os.Exit(4)
	}
	fmt.Fprintln(os.Stdout, "ok")
	os.Exit(0)
}

// TestCrossUIDPeerUsesGroupAccessibleControlSocket runs a real server as root
// and real clients as other UIDs. A peer in the socket group whose UID is
// allowlisted connects; a group member outside the allowlist is rejected by
// SO_PEERCRED; a UID outside the group cannot reach the socket at all.
func TestCrossUIDPeerUsesGroupAccessibleControlSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("running clients under other UIDs requires root")
	}
	const (
		allowedUID   = 47101
		strangerUID  = 47102
		outsiderUID  = 47103
		controlGroup = 47110
		privateGroup = 47111
	)
	directory, err := os.MkdirTemp("/tmp", "cr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chown(directory, 0, controlGroup); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	binary := copyTestBinary(t)

	group := uint32(controlGroup)
	server := startTestServer(t, ServerConfig{
		SocketPath:     filepath.Join(directory, "control.sock"),
		AllowedUIDs:    []uint32{allowedUID},
		SocketGroupGID: &group,
	})
	info, err := os.Lstat(server.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	if stat := info.Sys().(*syscall.Stat_t); info.Mode().Perm() != 0o660 || stat.Gid != controlGroup || stat.Uid != 0 {
		t.Fatalf("socket mode/owner/group = %04o/%d/%d, want 0660/0/%d", info.Mode().Perm(), stat.Uid, stat.Gid, controlGroup)
	}

	run := func(uid, primaryGID uint32, groups []uint32, extraEnvironment ...string) (string, error) {
		command := exec.Command(binary, "-test.run=^TestCrossUIDClientHelper$", "-test.count=1")
		command.Env = append([]string{
			crossUIDHelperEnvironment + "=1",
			crossUIDSocketEnvironment + "=" + server.SocketPath(),
		}, extraEnvironment...)
		command.Dir = "/"
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
			Uid: uid, Gid: primaryGID, Groups: groups,
		}}
		// Only stdout carries the helper's verdict. A coverage-instrumented
		// test binary adds its own warnings to stderr, which are kept for the
		// failure message but never compared.
		var stderr strings.Builder
		command.Stderr = &stderr
		output, err := command.Output()
		if err != nil && stderr.Len() > 0 {
			err = fmt.Errorf("%w (stderr: %q)", err, strings.TrimSpace(stderr.String()))
		}
		return strings.TrimSpace(string(output)), err
	}

	expected := []string{
		crossUIDServerEnvironment + "=0",
		crossUIDGroupEnvironment + "=" + strconv.FormatUint(controlGroup, 10),
	}
	if output, err := run(allowedUID, privateGroup, []uint32{controlGroup}, expected...); err != nil || output != "ok" {
		t.Fatalf("allowlisted group member: err=%v output=%q", err, output)
	}
	// SO_PEERCRED stays the authority: reaching the socket through the group
	// does not admit a UID that is not allowlisted.
	if output, err := run(strangerUID, privateGroup, []uint32{controlGroup}, expected...); err == nil || !strings.HasPrefix(output, "call-error") {
		t.Fatalf("group member outside the UID allowlist: err=%v output=%q, want rejected call", err, output)
	}
	if output, err := run(outsiderUID, privateGroup, nil, expected...); err == nil {
		t.Fatalf("UID outside the socket group connected: output=%q", output)
	}
	// A client that expects no socket group, or another server UID, refuses
	// the socket before dialing.
	if output, err := run(allowedUID, privateGroup, []uint32{controlGroup}, crossUIDServerEnvironment+"=0"); err == nil || !strings.HasPrefix(output, "client-error") {
		t.Fatalf("client without an expected group: err=%v output=%q, want refused socket", err, output)
	}
	if output, err := run(allowedUID, privateGroup, []uint32{controlGroup},
		crossUIDServerEnvironment+"=1", crossUIDGroupEnvironment+"="+strconv.FormatUint(controlGroup, 10)); err == nil || !strings.HasPrefix(output, "client-error") {
		t.Fatalf("client expecting another server UID: err=%v output=%q, want refused socket", err, output)
	}
}

func copyTestBinary(t *testing.T) string {
	t.Helper()
	source, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp("/tmp", "cr-bin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	target := filepath.Join(directory, "controlrpc.test")
	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(output, input); err != nil {
		_ = output.Close()
		t.Fatal(err)
	}
	if err := output.Close(); err != nil {
		t.Fatal(err)
	}
	return target
}
