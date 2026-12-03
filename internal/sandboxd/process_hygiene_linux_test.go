//go:build linux

package sandboxd_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/sandboxd"
)

const orphanReaperHelperEnvironment = "CIRCULUSD_SANDBOXD_ORPHAN_REAPER_HELPER"

// Orphaned descendants are reparented to sandboxd. The reaper must reap them
// without consuming the exit status of any process a runner waits for. The
// subreaper setting and SIGCHLD handling are process-wide, so the check runs
// in a child copy of the test binary.
func TestOrphanReaperReapsOrphansWithoutStealingRunnerExits(t *testing.T) {
	if os.Getenv(orphanReaperHelperEnvironment) == "1" {
		runOrphanReaperHelper(t)
		return
	}
	for _, executable := range []string{"/bin/sh", "/bin/sleep"} {
		if _, err := os.Stat(executable); err != nil {
			t.Skipf("development executable unavailable: %v", err)
		}
	}
	helper := exec.Command(os.Args[0], "-test.run=^TestOrphanReaperReapsOrphansWithoutStealingRunnerExits$", "-test.count=1", "-test.v")
	helper.Env = append(os.Environ(), orphanReaperHelperEnvironment+"=1")
	output, err := helper.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("--- PASS")) {
		t.Fatalf("orphan reaper helper failed: %v\n%s", err, output)
	}
}

func runOrphanReaperHelper(t *testing.T) {
	stop, err := sandboxd.StartOrphanReaper()
	if err != nil {
		t.Fatalf("StartOrphanReaper() error = %v", err)
	}
	defer stop()
	supervisor := newShellSupervisor(t, "orphan-reaper-test", sandboxd.NewDevelopmentExecRunner())

	// Every leader leaves two background children that outlive it, one of
	// them exiting at once, and exits with a distinctive status.
	const processes = 24
	results := make(chan sandboxd.ProcessResult, processes)
	var group sync.WaitGroup
	for index := range processes {
		group.Add(1)
		go func() {
			defer group.Done()
			results <- runShell(t, supervisor, fmt.Sprintf("orphan-%d", index),
				`/bin/sh -c 'exit 0' & /bin/sh -c '/bin/sleep 0.05' & exit 7`)
		}()
	}
	group.Wait()
	close(results)
	for result := range results {
		if result.Reason != sandboxd.ExitReasonExited || result.ExitCode != 7 || result.Error != "" {
			t.Fatalf("leader result = %#v, want its own exit status 7", result)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); ; {
		zombies := zombieChildren(t, os.Getpid())
		if len(zombies) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("orphaned children %v were never reaped", zombies)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// zombieChildren lists the exited but unreaped children of parent.
func zombieChildren(t *testing.T, parent int) []int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatalf("read /proc: %v", err)
	}
	var zombies []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile("/proc/" + entry.Name() + "/stat")
		if err != nil {
			continue
		}
		fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		if len(fields) > 1 && fields[0] == "Z" && fields[1] == strconv.Itoa(parent) {
			zombies = append(zombies, pid)
		}
	}
	return zombies
}

// A cancel must end every descendant of the process, including one that left
// the process group with setsid and still holds the output pipe.
func TestCgroupExecRunnerCancelKillsDetachedDescendants(t *testing.T) {
	t.Parallel()

	root := delegatedCgroupRoot(t)
	runner, err := sandboxd.NewCgroupExecRunner(root)
	if err != nil {
		t.Fatalf("NewCgroupExecRunner() error = %v", err)
	}
	supervisor := newShellSupervisor(t, "cgroup-cancel-test", runner)
	pidFile := filepath.Join(t.TempDir(), "descendant.pid")
	created, err := supervisor.Spawn(context.Background(), shellRequest(t, "cgroup-cancel",
		`/usr/bin/setsid /bin/sh -c 'echo $$ > "$1"; exec /bin/sleep 60' descendant "$1" &
exec /bin/sleep 60`, pidFile))
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	pid := waitForPIDFile(t, pidFile)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })

	started := time.Now()
	if err := supervisor.Signal(context.Background(), created.Handle, sandboxd.SignalCancel); err != nil {
		t.Fatalf("Signal(cancel) error = %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := supervisor.Wait(ctx, created.Handle)
	if err != nil {
		t.Fatalf("Wait() error = %v", err)
	}
	// A surviving pipe holder would hold the process open for the post-exit
	// drain window and then be detached, still running.
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("Wait() returned %v after cancel; a descendant held the output open", elapsed)
	}
	if result.Reason != sandboxd.ExitReasonCanceled {
		t.Fatalf("Wait() = %#v, want canceled", result)
	}
	if processAlive(pid) {
		t.Fatalf("setsid descendant %d survived cancel", pid)
	}
	assertNoProcessCgroups(t, root)
}

// A descendant that outlives its leader without holding any output is ended
// when the process finishes, so it cannot coexist with later invocations.
func TestCgroupExecRunnerReleasesDescendantsWhenLeaderExits(t *testing.T) {
	t.Parallel()

	root := delegatedCgroupRoot(t)
	runner, err := sandboxd.NewCgroupExecRunner(root)
	if err != nil {
		t.Fatalf("NewCgroupExecRunner() error = %v", err)
	}
	supervisor := newShellSupervisor(t, "cgroup-release-test", runner)
	pidFile := filepath.Join(t.TempDir(), "descendant.pid")
	created, err := supervisor.Spawn(context.Background(), shellRequest(t, "cgroup-release",
		`/usr/bin/setsid /bin/sh -c 'echo $$ > "$1"; exec /bin/sleep 60' descendant "$1" </dev/null >/dev/null 2>&1 &
while [ ! -s "$1" ]; do /bin/sleep 0.01; done
exit 3`, pidFile))
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := supervisor.Wait(ctx, created.Handle)
	if err != nil {
		t.Fatalf("Wait() error = %v", err)
	}
	pid := waitForPIDFile(t, pidFile)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	if result.Reason != sandboxd.ExitReasonExited || result.ExitCode != 3 {
		t.Fatalf("Wait() = %#v, want the leader's exit status 3", result)
	}
	if processAlive(pid) {
		t.Fatalf("descendant %d outlived its finished process", pid)
	}
	assertNoProcessCgroups(t, root)
}

// A tool that shares sandboxd's UID can create cgroups below its own. They
// must not keep its cgroup alive or delay its result (review 2026-12-02, X-3).
func TestCgroupExecRunnerRemovesCgroupsCreatedByTheTool(t *testing.T) {
	t.Parallel()

	root := delegatedCgroupRoot(t)
	runner, err := sandboxd.NewCgroupExecRunner(root)
	if err != nil {
		t.Fatalf("NewCgroupExecRunner() error = %v", err)
	}
	supervisor := newShellSupervisor(t, "cgroup-nested-test", runner)
	pidFile := filepath.Join(t.TempDir(), "descendant.pid")
	started := time.Now()
	created, err := supervisor.Spawn(context.Background(), shellRequest(t, "cgroup-nested",
		`own="$1/$(/usr/bin/basename "$(/bin/sed -n 's/^0:://p' /proc/self/cgroup)")"
/bin/mkdir "$own/nested" "$own/nested/deeper" || exit 9
/bin/sleep 60 </dev/null >/dev/null 2>&1 &
echo $! > "$own/nested/deeper/cgroup.procs" || exit 10
echo $! > "$2"
exit 0`, root, pidFile))
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := supervisor.Wait(ctx, created.Handle)
	if err != nil {
		t.Fatalf("Wait() error = %v", err)
	}
	elapsed := time.Since(started)
	pid := waitForPIDFile(t, pidFile)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	if result.Reason != sandboxd.ExitReasonExited || result.ExitCode != 0 {
		t.Fatalf("Wait() = %#v, want a clean exit", result)
	}
	if processAlive(pid) {
		t.Fatalf("descendant %d in a nested cgroup outlived its finished process", pid)
	}
	assertNoProcessCgroups(t, root)
	if elapsed >= time.Second {
		t.Fatalf("result took %s, want it without waiting out the cgroup release timeout", elapsed)
	}
}

func TestExecRunnersReportTheirProcessContainment(t *testing.T) {
	t.Parallel()

	type reporter interface {
		ProcessContainment() sandboxd.ProcessContainment
	}
	if got := sandboxd.NewDevelopmentExecRunner().(reporter).ProcessContainment(); got != sandboxd.ProcessContainmentProcessGroup {
		t.Fatalf("development runner containment = %q, want %q", got, sandboxd.ProcessContainmentProcessGroup)
	}
	runner, err := sandboxd.NewCgroupExecRunner(delegatedCgroupRoot(t))
	if err != nil {
		t.Fatalf("NewCgroupExecRunner() error = %v", err)
	}
	if got := runner.(reporter).ProcessContainment(); got != sandboxd.ProcessContainmentCgroup {
		t.Fatalf("cgroup runner containment = %q, want %q", got, sandboxd.ProcessContainmentCgroup)
	}
	supervisor := newShellSupervisor(t, "containment-report", runner)
	if got := supervisor.ProcessContainment(); got != sandboxd.ProcessContainmentCgroup {
		t.Fatalf("supervisor containment = %q, want %q", got, sandboxd.ProcessContainmentCgroup)
	}
}

func TestNewCgroupExecRunnerFailsClosedWithoutDelegatedCgroup(t *testing.T) {
	t.Parallel()

	for _, root := range []string{"", "relative/cgroup", "/", "/sys/fs/cgroup/../cgroup"} {
		if _, err := sandboxd.NewCgroupExecRunner(root); !errors.Is(err, sandboxd.ErrInvalidConfig) {
			t.Fatalf("NewCgroupExecRunner(%q) error = %v, want ErrInvalidConfig", root, err)
		}
	}
	notCgroup := t.TempDir()
	_, err := sandboxd.NewCgroupExecRunner(notCgroup)
	if !errors.Is(err, sandboxd.ErrProcessCgroupUnavailable) || !strings.Contains(err.Error(), "not a cgroup v2 directory") {
		t.Fatalf("NewCgroupExecRunner(%q) error = %v, want ErrProcessCgroupUnavailable naming cgroup v2", notCgroup, err)
	}
	missing := filepath.Join(notCgroup, "missing")
	if _, err := sandboxd.NewCgroupExecRunner(missing); !errors.Is(err, sandboxd.ErrProcessCgroupUnavailable) {
		t.Fatalf("NewCgroupExecRunner(%q) error = %v, want ErrProcessCgroupUnavailable", missing, err)
	}
}

// Output a process wrote before it exited still reaches a client that stays
// attached but reads slowly, even past the post-exit drain window.
func TestSupervisorDeliversExitedOutputToSlowClient(t *testing.T) {
	t.Parallel()

	for _, executable := range []string{"/bin/sh", "/usr/bin/head"} {
		if _, err := os.Stat(executable); err != nil {
			t.Skipf("development executable unavailable: %v", err)
		}
	}
	supervisor := newShellSupervisor(t, "slow-client-test", sandboxd.NewDevelopmentExecRunner())
	// Larger than the attachment queue, small enough to leave in the pipe, so
	// the leader exits while the producer is paused.
	const outputBytes = 100 << 10
	created, err := supervisor.Spawn(context.Background(), shellRequest(t, "slow-client",
		fmt.Sprintf("/usr/bin/head -c %d /dev/zero", outputBytes)))
	if err != nil {
		t.Fatalf("Spawn() error = %v", err)
	}
	attachment, err := supervisor.Attach(context.Background(), created.Handle, 0)
	if err != nil {
		t.Fatalf("Attach() error = %v", err)
	}
	defer attachment.Close()
	// Stay attached without reading for longer than the drain window.
	time.Sleep(3 * time.Second)
	events, streamErr := collectAttachment(t, attachment)
	if streamErr != nil {
		t.Fatalf("slow attachment error = %v, want complete delivery", streamErr)
	}
	received := 0
	for _, event := range events {
		received += len(event.Data)
	}
	if received != outputBytes || events[len(events)-1].Type != sandboxd.EventExit {
		t.Fatalf("slow attachment received %d bytes ending with %q, want %d bytes and the exit",
			received, events[len(events)-1].Type, outputBytes)
	}
	if exit := events[len(events)-1].Result; exit.Reason != sandboxd.ExitReasonExited || exit.ExitCode != 0 {
		t.Fatalf("exit = %#v, want a clean exit", exit)
	}
}

var delegatedCgroupSequence atomic.Uint64

// delegatedCgroupRoot creates an empty cgroup v2 directory beneath the test
// process's own cgroup, skipping when the host does not delegate one.
func delegatedCgroupRoot(t *testing.T) string {
	t.Helper()

	for _, executable := range []string{"/bin/sh", "/bin/sleep", "/usr/bin/setsid"} {
		if _, err := os.Stat(executable); err != nil {
			t.Skipf("development executable unavailable: %v", err)
		}
	}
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
		fmt.Sprintf("circulusd-sandboxd-test-%d-%d", os.Getpid(), delegatedCgroupSequence.Add(1)))
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Skipf("cgroup v2 is not delegated to the test process: %v", err)
	}
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(root, "cgroup.kill"), []byte("1"), 0)
		for deadline := time.Now().Add(5 * time.Second); removeCgroupTree(root) != nil && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond)
		}
	})
	if _, err := os.Stat(filepath.Join(root, "cgroup.kill")); err != nil {
		t.Skipf("cgroup v2 has no cgroup.kill: %v", err)
	}
	return root
}

// removeCgroupTree removes a cgroup and every cgroup below it, deepest first.
func removeCgroupTree(path string) error {
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			_ = removeCgroupTree(filepath.Join(path, entry.Name()))
		}
	}
	return os.Remove(path)
}

func assertNoProcessCgroups(t *testing.T, root string) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read process cgroup root: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			t.Fatalf("process cgroup %q was not removed", entry.Name())
		}
	}
}

func newShellSupervisor(t *testing.T, sandboxID string, runner sandboxd.Runner) *sandboxd.Supervisor {
	t.Helper()
	supervisor, err := sandboxd.NewSupervisor(sandboxd.Config{
		Authority:         sandboxd.LaunchAuthority{SandboxID: sandboxID, Generation: 1},
		WorkspaceRoot:     t.TempDir(),
		Commands:          map[string]string{"shell": "/bin/sh"},
		Runner:            runner,
		ReplayLimitBytes:  1 << 20,
		ReplayLimitEvents: 4096,
		SubscriberBuffer:  16,
		ReadChunkBytes:    4096,
	})
	if err != nil {
		t.Fatalf("NewSupervisor() error = %v", err)
	}
	return supervisor
}

func shellRequest(t *testing.T, id, script string, arguments ...string) sandboxd.SpawnRequest {
	t.Helper()
	command, err := sandboxd.ParseCommandName("shell")
	if err != nil {
		t.Fatalf("ParseCommandName() error = %v", err)
	}
	workingDirectory, err := sandboxd.ParseWorkspacePath("")
	if err != nil {
		t.Fatalf("ParseWorkspacePath() error = %v", err)
	}
	return sandboxd.SpawnRequest{
		RequestID:        id + "-request",
		ProcessID:        id + "-process",
		InvocationID:     id + "-invocation",
		Command:          command,
		Arguments:        append([]string{"-c", script, "leader"}, arguments...),
		WorkingDirectory: workingDirectory,
		StdinMode:        sandboxd.StdinClosed,
		OutputLimitBytes: 1 << 20,
	}
}

func runShell(t *testing.T, supervisor *sandboxd.Supervisor, id, script string) sandboxd.ProcessResult {
	t.Helper()
	created, err := supervisor.Spawn(context.Background(), shellRequest(t, id, script))
	if err != nil {
		t.Errorf("Spawn(%s) error = %v", id, err)
		return sandboxd.ProcessResult{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := supervisor.Wait(ctx, created.Handle)
	if err != nil {
		t.Errorf("Wait(%s) error = %v", id, err)
	}
	return result
}

func waitForPIDFile(t *testing.T, path string) int {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; {
		if data, err := os.ReadFile(path); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 0 {
				return pid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("descendant did not record its PID in %s", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
