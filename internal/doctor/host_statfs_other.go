//go:build !unix

package doctor

import "errors"

// localFileSystemStats has no implementation outside Unix. The host.disk probe
// then reports that the data filesystem cannot be inspected.
func localFileSystemStats(string) (FileSystemStats, error) {
	return FileSystemStats{}, errors.New("doctor: filesystem statistics are not supported on this operating system")
}
