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

// Poll non-blocking flock so a request deadline can interrupt a wait for
// either a shared prefix lock or an exclusive key lock.
func acquireLock(ctx context.Context, file *os.File, mode lockMode) error {
	const pollInterval = 2 * time.Millisecond
	operation := syscall.LOCK_EX
	if mode == lockShared {
		operation = syscall.LOCK_SH
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(file.Fd()), operation|syscall.LOCK_NB)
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

func releaseLock(file *os.File) {
	_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
}
