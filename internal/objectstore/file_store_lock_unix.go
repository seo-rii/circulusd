//go:build unix

package objectstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// acquireExclusiveLock takes an exclusive advisory lock on file while honoring
// the caller's context. flock(2) blocks on a conflicting lock unless LOCK_NB is
// set, so a blocking LOCK_EX would ignore ctx for the entire wait — a request
// deadline could not interrupt a contended key. Instead poll with a
// non-blocking flock and wait for the lock or ctx between attempts.
func acquireExclusiveLock(ctx context.Context, file *os.File) error {
	const pollInterval = 2 * time.Millisecond
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return fmt.Errorf("lock object: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// releaseExclusiveLock drops the advisory lock taken by acquireExclusiveLock.
func releaseExclusiveLock(file *os.File) {
	_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
}
