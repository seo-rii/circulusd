//go:build linux

package sandboxd

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// orphanSweepInterval is the safety net for SIGCHLD deliveries that the
	// kernel coalesced while the reaper was busy.
	orphanSweepInterval = time.Second
	// orphanRetryInterval is how soon the reaper looks again when an exited
	// runner child, which its runner is about to wait for, hides the rest.
	orphanRetryInterval = 10 * time.Millisecond
)

// siginfoFieldsOffset is the offset of the si_pid union in siginfo_t: three
// ints, padded to pointer alignment. golang.org/x/sys/unix leaves it opaque.
const siginfoFieldsOffset = (3*4 + unsafe.Sizeof(uintptr(0)) - 1) &^ (unsafe.Sizeof(uintptr(0)) - 1)

// StartOrphanReaper makes the calling process a child subreaper and reaps
// every exited child that no runner waits for. sandboxd runs it once: as the
// PID 1 of a sandbox, or as a subreaper otherwise, it inherits every orphaned
// descendant of its tools, and an unreaped zombie keeps its PID charged to the
// sandbox's pids.max. Children started by a Runner keep their exit status for
// the runner's own Wait. The returned function stops reaping.
func StartOrphanReaper() (func(), error) {
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		return nil, fmt.Errorf("sandboxd: become a child subreaper: %w", err)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, unix.SIGCHLD)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		sweep := time.NewTicker(orphanSweepInterval)
		defer sweep.Stop()
		retry := time.NewTimer(orphanRetryInterval)
		defer retry.Stop()
		for {
			retry.Stop()
			if reapOrphans() {
				retry.Reset(orphanRetryInterval)
			}
			select {
			case <-stop:
				return
			case <-signals:
			case <-sweep.C:
			case <-retry.C:
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			signal.Stop(signals)
			close(stop)
			<-done
		})
	}, nil
}

// reapOrphans reaps exited children that are not managed by a runner, and
// reports whether an exited managed child hid any further ones. waitid with
// WNOWAIT names the next exited child without consuming its status, so a
// managed child's status is always left for its runner.
func reapOrphans() (blocked bool) {
	managedChildren.mu.Lock()
	defer managedChildren.mu.Unlock()
	for {
		var info unix.Siginfo
		err := unix.Waitid(unix.P_ALL, 0, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			// ECHILD: there are no children at all.
			return false
		}
		pid := int(*(*int32)(unsafe.Add(unsafe.Pointer(&info), siginfoFieldsOffset)))
		if pid <= 0 {
			return false
		}
		if _, managed := managedChildren.pids[pid]; managed {
			return true
		}
		var status unix.WaitStatus
		if _, err := unix.Wait4(pid, &status, unix.WNOHANG, nil); err != nil && !errors.Is(err, unix.EINTR) {
			return false
		}
	}
}
