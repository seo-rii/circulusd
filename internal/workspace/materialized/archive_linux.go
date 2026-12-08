//go:build linux

package materialized

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/hancomac/circulusd/internal/workspace/manifest"
	"golang.org/x/sys/unix"
)

// ExportArchive writes a guest projection of a quiescent, validated workspace.
// A failed export must be discarded. Reopening a file cannot follow a symlink
// or cross a mount and its bytes must still match the scanned manifest.
func ExportArchive(ctx context.Context, root string, output io.Writer, limits Limits) (ScanResult, error) {
	if output == nil {
		return ScanResult{}, errors.New("workspace archive writer is required")
	}
	result, err := Scan(ctx, root, limits)
	if err != nil {
		return ScanResult{}, err
	}
	parent, err := openAbsoluteDirectory(filepath.Dir(root))
	if err != nil {
		return ScanResult{}, err
	}
	defer unix.Close(parent)
	dir, err := openDirectoryAt(parent, filepath.Base(root))
	if err != nil {
		return ScanResult{}, err
	}
	defer unix.Close(dir)
	writer := tar.NewWriter(output)
	for _, entry := range result.entries {
		if err := ctx.Err(); err != nil {
			return ScanResult{}, err
		}
		h := &tar.Header{Name: entry.Path, Mode: int64(entry.Mode), Size: entry.Size, Format: tar.FormatGNU}
		switch entry.Type {
		case manifest.File:
			h.Typeflag = tar.TypeReg
		case manifest.Directory:
			h.Typeflag = tar.TypeDir
		case manifest.Symlink:
			h.Typeflag, h.Linkname = tar.TypeSymlink, entry.SymlinkTarget
		}
		if err := writer.WriteHeader(h); err != nil {
			return ScanResult{}, err
		}
		if entry.Type == manifest.File {
			if err := writeArchiveFile(ctx, dir, entry, writer); err != nil {
				return ScanResult{}, err
			}
		}
	}
	if err := writer.Close(); err != nil {
		return ScanResult{}, err
	}
	return result, nil
}

func writeArchiveFile(ctx context.Context, dir int, entry manifest.Entry, writer io.Writer) error {
	fd, err := unix.Openat2(dir, entry.Path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), entry.Path)
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size != entry.Size {
		return ErrConcurrentMutation
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(writer, hash), io.LimitReader(&contextReader{ctx, file}, entry.Size))
	if err != nil {
		return err
	}
	if n != entry.Size || "sha256:"+hex.EncodeToString(hash.Sum(nil)) != entry.ContentDigest {
		return ErrConcurrentMutation
	}
	return nil
}

// ImportArchive accepts only regular files, directories and symlinks. No
// archive-supplied path is ever used to write a host file. Content-addressed
// temporary blobs feed the same manifest checks and atomic no-overwrite
// materializer as other workspace projections.
func ImportArchive(ctx context.Context, target string, input io.Reader, limits Limits) (ScanResult, error) {
	return ImportArchiveAs(ctx, target, input, limits, Ownership{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())})
}

// ImportArchiveAs sets the owner of the verified projection at publication.
func ImportArchiveAs(ctx context.Context, target string, input io.Reader, limits Limits, owner Ownership) (ScanResult, error) {
	if ctx == nil || input == nil {
		return ScanResult{}, ErrInvalidContext
	}
	if err := validateLimits(limits); err != nil {
		return ScanResult{}, err
	}
	const metadataPerEntry = 16 << 10
	if int64(limits.MaxEntries) > (math.MaxInt64-limits.MaxTotalBytes-(1<<20)-1)/metadataPerEntry {
		return ScanResult{}, ErrInvalidLimits
	}
	blobs, err := os.MkdirTemp("", "circulusd-workspace-blobs-")
	if err != nil {
		return ScanResult{}, err
	}
	defer os.RemoveAll(blobs)
	maximum := limits.MaxTotalBytes + int64(limits.MaxEntries)*metadataPerEntry + (1 << 20)
	raw := &io.LimitedReader{R: &contextReader{ctx, input}, N: maximum + 1}
	reader := tar.NewReader(raw)
	var entries []manifest.Entry
	var total int64
	for {
		before := raw.N
		h, err := reader.Next()
		if err == io.EOF {
			if before-raw.N < 1024 {
				return ScanResult{}, io.ErrUnexpectedEOF
			}
			break
		}
		if err != nil {
			return ScanResult{}, err
		}
		if h.Typeflag == tar.TypeDir && (h.Name == "." || h.Name == "./") {
			continue
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		}
		if len(entries) >= limits.MaxEntries || h.Size > limits.MaxFileBytes || h.Size > limits.MaxTotalBytes-total {
			return ScanResult{}, ErrLimitExceeded
		}
		if h.Mode < 0 || h.Mode > 0777 || len(h.PAXRecords) > 0 || (h.Typeflag != tar.TypeReg && h.Size != 0) {
			return ScanResult{}, ErrUnsupportedFileType
		}
		entry := manifest.Entry{Path: name, Mode: uint32(h.Mode), Size: h.Size}
		switch h.Typeflag {
		case tar.TypeReg:
			entry.Type = manifest.File
			entry.ContentDigest, err = storeArchiveBlob(blobs, reader, h.Size)
			if err != nil {
				return ScanResult{}, err
			}
			total += h.Size
		case tar.TypeDir:
			entry.Type = manifest.Directory
		case tar.TypeSymlink:
			entry.Type, entry.SymlinkTarget = manifest.Symlink, h.Linkname
		default:
			return ScanResult{}, ErrUnsupportedFileType
		}
		entries = append(entries, entry)
	}
	// Some tar writers pad to a block boundary. A second archive or
	// trailing non-padding bytes must not be silently discarded.
	var padding [8192]byte
	for {
		n, err := raw.Read(padding[:])
		for _, b := range padding[:n] {
			if b != 0 {
				return ScanResult{}, errors.New("nonzero workspace archive trailer")
			}
		}
		if raw.N == 0 {
			return ScanResult{}, ErrLimitExceeded
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return ScanResult{}, err
		}
	}
	canonical, err := manifest.NewCanonical(entries)
	if err != nil {
		return ScanResult{}, err
	}
	digest, err := canonical.RootDigest()
	if err != nil {
		return ScanResult{}, err
	}
	snapshot := Snapshot{RootDigest: digest, Entries: canonical.Entries()}
	if err := Materialize(ctx, target, snapshot, archiveBlobs(blobs), limits, owner); err != nil {
		return ScanResult{}, err
	}
	return ScanResult{entries: snapshot.Entries, rootDigest: digest, totalBytes: total}, nil
}

type archiveBlobs string

func (dir archiveBlobs) Open(_ context.Context, digest string) (io.ReadCloser, error) {
	return os.Open(filepath.Join(string(dir), strings.TrimPrefix(digest, "sha256:")))
}

func storeArchiveBlob(dir string, input io.Reader, size int64) (string, error) {
	file, err := os.CreateTemp(dir, "blob-")
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(file, hash), input)
	if err := errors.Join(copyErr, file.Close()); err != nil {
		return "", err
	}
	if n != size {
		return "", io.ErrUnexpectedEOF
	}
	digest := fmt.Sprintf("%x", hash.Sum(nil))
	if err := os.Rename(file.Name(), filepath.Join(dir, digest)); err != nil {
		return "", err
	}
	return "sha256:" + digest, nil
}
