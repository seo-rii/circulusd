//go:build unix

package doctor

import (
	"math"

	"golang.org/x/sys/unix"
)

func localFileSystemStats(path string) (FileSystemStats, error) {
	var stats unix.Statfs_t
	if err := unix.Statfs(path, &stats); err != nil {
		return FileSystemStats{}, err
	}
	blockSize := uint64(stats.Bsize)
	freeBlocks := uint64(stats.Bavail)
	freeBytes := uint64(math.MaxUint64)
	if blockSize == 0 || freeBlocks <= math.MaxUint64/blockSize {
		freeBytes = freeBlocks * blockSize
	}
	return FileSystemStats{
		FreeBytes:  freeBytes,
		FreeInodes: uint64(stats.Ffree),
	}, nil
}
