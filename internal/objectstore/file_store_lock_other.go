//go:build !unix

package objectstore

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// acquireLock reports that FileStore cannot lock keys on this
// platform. FileStore relies on flock(2) advisory locks, which exist only on
// Unix systems; failing every operation keeps two writers from racing.
func acquireLock(context.Context, *os.File, lockMode) error {
	return fmt.Errorf("lock object: %w", errors.ErrUnsupported)
}

func releaseLock(*os.File) {}
