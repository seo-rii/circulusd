//go:build unix

package doctor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLocalHostSourcesReadFileSystemStatistics(t *testing.T) {
	stats, err := LocalHostSources().StatFS(os.TempDir())
	if err != nil {
		t.Fatalf("StatFS() error = %v", err)
	}
	if stats.FreeBytes == 0 {
		t.Fatalf("StatFS() = %+v, want free space on the temporary filesystem", stats)
	}
	if _, err := LocalHostSources().StatFS(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("StatFS() accepted a path that does not exist")
	}
}
