//go:build linux

package materialized

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A sandbox process can replace a regular file with a FIFO after Scan has
// stat'ed it. Opening a FIFO that has no writer blocks, and the open does not
// observe ctx, so the scan must not block on it.
func TestScanDoesNotBlockWhenAFileBecomesAFIFOBeforeOpen(t *testing.T) {
	root := filepath.Join(t.TempDir(), "workspace")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(root, "file")
	if err := os.WriteFile(fifo, []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	scanBeforeFileOpen = func(directoryFD int, name string) {
		if name != "file" {
			return
		}
		if err := unix.Unlinkat(directoryFD, name, 0); err != nil {
			t.Errorf("unlink before open: %v", err)
		}
		if err := unix.Mkfifoat(directoryFD, name, 0o644); err != nil {
			t.Errorf("mkfifo before open: %v", err)
		}
	}
	defer func() { scanBeforeFileOpen = nil }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := Scan(ctx, root, Limits{MaxEntries: 16, MaxFileBytes: 1 << 20, MaxTotalBytes: 1 << 20})
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, ErrConcurrentMutation) {
			t.Fatalf("Scan() error = %v, want ErrConcurrentMutation", err)
		}
	case <-time.After(10 * time.Second):
		// Release the blocked open so the goroutine can finish.
		if writer, err := os.OpenFile(fifo, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
			_ = writer.Close()
		}
		t.Fatal("Scan() blocked opening a FIFO that replaced a regular file")
	}
}

func TestScanBoundsDirectoryDepth(t *testing.T) {
	t.Parallel()

	limits := Limits{MaxEntries: 4 * MaxScanDepth, MaxFileBytes: 1, MaxTotalBytes: 1}
	for _, test := range []struct {
		depth   int
		wantErr error
	}{
		{depth: MaxScanDepth},
		{depth: MaxScanDepth + 1, wantErr: ErrLimitExceeded},
	} {
		root := filepath.Join(t.TempDir(), "workspace")
		deepest := filepath.Join(append([]string{root}, strings.Split(strings.Repeat("d/", test.depth), "/")...)...)
		if err := os.MkdirAll(deepest, 0o755); err != nil {
			t.Fatal(err)
		}
		result, err := Scan(context.Background(), root, limits)
		if !errors.Is(err, test.wantErr) {
			t.Fatalf("Scan(depth %d) error = %v, want %v", test.depth, err, test.wantErr)
		}
		if test.wantErr == nil && len(result.Entries()) != test.depth {
			t.Fatalf("Scan(depth %d) entries = %d, want %d", test.depth, len(result.Entries()), test.depth)
		}
	}
}
