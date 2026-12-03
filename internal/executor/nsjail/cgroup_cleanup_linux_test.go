//go:build linux

package nsjail

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var delegatedCgroupSequence atomic.Uint64

// delegatedCgroupRoot creates a private cgroup v2 directory beneath the test
// process's own cgroup, skipping when the host does not delegate one.
func delegatedCgroupRoot(t *testing.T) string {
	t.Helper()
	membership, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skipf("read /proc/self/cgroup: %v", err)
	}
	ownPath := ""
	for _, line := range strings.Split(string(membership), "\n") {
		if path, found := strings.CutPrefix(line, "0::"); found {
			ownPath = path
		}
	}
	mountPoint := ""
	mounts, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		t.Skipf("read /proc/self/mountinfo: %v", err)
	}
	scanner := bufio.NewScanner(mounts)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		for index, field := range fields {
			if field == "-" && index+1 < len(fields) && fields[index+1] == "cgroup2" && len(fields) > 4 && fields[3] == "/" {
				mountPoint = fields[4]
			}
		}
	}
	_ = mounts.Close()
	if ownPath == "" || mountPoint == "" {
		t.Skip("no cgroup v2 hierarchy is mounted for the test process")
	}
	root := filepath.Join(mountPoint, ownPath,
		fmt.Sprintf("circulusd-nsjail-test-%d-%d", os.Getpid(), delegatedCgroupSequence.Add(1)))
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Skipf("cgroup v2 is not delegated to the test process: %v", err)
	}
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(root, "cgroup.kill"), []byte("1"), 0)
		for deadline := time.Now().Add(5 * time.Second); removeTestCgroupTree(root) != nil && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
	})
	if err := os.Chmod(root, 0o700); err != nil {
		t.Skipf("cgroup v2 directory mode cannot be set: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "cgroup.kill")); err != nil {
		t.Skipf("cgroup v2 has no cgroup.kill: %v", err)
	}
	return root
}

func removeTestCgroupTree(path string) error {
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			_ = removeTestCgroupTree(filepath.Join(path, entry.Name()))
		}
	}
	return os.Remove(path)
}

// NsJail creates NSJAIL.<pid> below the generation cgroup and removes it only
// on a normal exit. After Kill's SIGKILL it stays behind, and Destroy must
// still remove the generation instead of failing with EBUSY for good.
func TestInstanceDestroyRemovesCgroupLeftByKilledNsJail(t *testing.T) {
	t.Parallel()
	cgroupRoot := delegatedCgroupRoot(t)
	fixture := newLauncherFixtureWithCgroupRoot(t, cgroupRoot)
	process := &fakeCgroupLaunchedProcess{fakeLaunchedProcess: newFakeLaunchedProcess()}
	instance, err := newLauncher(&recordingProcessStarter{process: process}).Start(context.Background(), fixture.plan)
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	// What NsJail leaves after SIGKILL: its per-jail cgroup, with one more
	// cgroup that the jailed supervisor created below it.
	leftover := filepath.Join(fixture.plan.cgroupPath, "NSJAIL.4242")
	if err := os.MkdirAll(filepath.Join(leftover, "process-0000000000000001"), 0o755); err != nil {
		t.Fatalf("create NsJail cgroup: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := instance.Destroy(ctx); err != nil {
		t.Fatalf("Destroy() error = %v", err)
	}
	if _, err := os.Lstat(fixture.plan.cgroupPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cgroup generation remains after Destroy: %v", err)
	}
	if signals := process.signalSnapshot(); len(signals) != 1 {
		t.Fatalf("leader signals = %v, want one SIGKILL", signals)
	}
}
