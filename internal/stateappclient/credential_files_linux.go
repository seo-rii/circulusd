//go:build linux

package stateappclient

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	minimumEncodedRootKeyBytes = 64
	maximumEncodedRootKeyBytes = 512
	maximumCredentialPathBytes = 4096
)

type pinnedRootKeyFile struct {
	file   *os.File
	status unix.Stat_t
}

func loadRootKeyFiles(paths ...string) ([][]byte, error) {
	files := make([]*pinnedRootKeyFile, 0, len(paths))
	defer func() {
		for _, pinned := range files {
			_ = pinned.file.Close()
		}
	}()
	for _, path := range paths {
		pinned, err := openRootKeyFile(path, uint32(os.Geteuid()))
		if err != nil {
			return nil, err
		}
		files = append(files, pinned)
		for _, prior := range files[:len(files)-1] {
			if prior.status.Dev == pinned.status.Dev && prior.status.Ino == pinned.status.Ino {
				return nil, fmt.Errorf("%w: operation paths resolve to the same file", ErrInvalidCredentialFile)
			}
		}
	}
	keys := make([][]byte, 0, len(files))
	for _, pinned := range files {
		key, err := readPinnedRootKey(pinned)
		if err != nil {
			for _, loaded := range keys {
				clear(loaded)
			}
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func loadRootKeyFile(path string, expectedOwnerUID uint32) ([]byte, error) {
	pinned, err := openRootKeyFile(path, expectedOwnerUID)
	if err != nil {
		return nil, err
	}
	defer pinned.file.Close()
	return readPinnedRootKey(pinned)
}

func openRootKeyFile(path string, expectedOwnerUID uint32) (*pinnedRootKeyFile, error) {
	if !validCredentialPath(path) {
		return nil, fmt.Errorf("%w: path must be canonical and absolute", ErrInvalidCredentialFile)
	}
	rootDescriptor, err := unix.Open(
		string(filepath.Separator),
		unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: open filesystem root: %v", ErrInvalidCredentialFile, err)
	}
	currentDescriptor := rootDescriptor
	components := strings.Split(strings.TrimPrefix(path, string(filepath.Separator)), string(filepath.Separator))
	for index, component := range components {
		final := index == len(components)-1
		flags := uint64(unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW)
		if final {
			flags = uint64(unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK)
		}
		nextDescriptor, openErr := unix.Openat2(currentDescriptor, component, &unix.OpenHow{
			Flags: flags,
			Resolve: uint64(
				unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
			),
		})
		_ = unix.Close(currentDescriptor)
		if openErr != nil {
			return nil, fmt.Errorf("%w: open credential path: %v", ErrInvalidCredentialFile, openErr)
		}
		currentDescriptor = nextDescriptor

		var status unix.Stat_t
		if statErr := unix.Fstat(currentDescriptor, &status); statErr != nil {
			_ = unix.Close(currentDescriptor)
			return nil, fmt.Errorf("%w: inspect credential path: %v", ErrInvalidCredentialFile, statErr)
		}
		if !final {
			if !trustedCredentialDirectory(status, expectedOwnerUID) {
				_ = unix.Close(currentDescriptor)
				return nil, fmt.Errorf("%w: credential parent owner or mode is unsafe", ErrInvalidCredentialFile)
			}
			continue
		}
		if problem := rootKeyFileProblem(status, expectedOwnerUID); problem != "" {
			_ = unix.Close(currentDescriptor)
			return nil, fmt.Errorf("%w: %s", ErrInvalidCredentialFile, problem)
		}
		file := os.NewFile(uintptr(currentDescriptor), "state-app-root-key")
		if file == nil {
			_ = unix.Close(currentDescriptor)
			return nil, fmt.Errorf("%w: credential file descriptor is unavailable", ErrInvalidCredentialFile)
		}
		return &pinnedRootKeyFile{file: file, status: status}, nil
	}
	_ = unix.Close(currentDescriptor)
	return nil, fmt.Errorf("%w: credential path has no file component", ErrInvalidCredentialFile)
}

func readPinnedRootKey(pinned *pinnedRootKeyFile) ([]byte, error) {
	if pinned == nil || pinned.file == nil {
		return nil, fmt.Errorf("%w: credential file is unavailable", ErrInvalidCredentialFile)
	}
	encoded := make([]byte, int(pinned.status.Size))
	defer clear(encoded)
	if _, err := io.ReadFull(pinned.file, encoded); err != nil {
		return nil, fmt.Errorf("%w: read credential file: %v", ErrInvalidCredentialFile, err)
	}
	var trailing [1]byte
	if count, err := pinned.file.Read(trailing[:]); count != 0 || err != io.EOF {
		clear(trailing[:])
		return nil, fmt.Errorf("%w: credential file changed while it was read", ErrInvalidCredentialFile)
	}
	clear(trailing[:])

	var after unix.Stat_t
	if err := unix.Fstat(int(pinned.file.Fd()), &after); err != nil || !sameCredentialFileStatus(pinned.status, after) {
		return nil, fmt.Errorf("%w: credential file changed while it was read", ErrInvalidCredentialFile)
	}
	// The format stays exact (no trailing newline, see
	// docs/reference/state-app-credentials.md); these checks only say which
	// rule a file breaks, without disclosing its contents.
	if encoded[len(encoded)-1] == '\n' {
		return nil, fmt.Errorf("%w: credential file ends with a newline; write the key without one (openssl rand -hex 32 | tr -d '\\n')", ErrInvalidCredentialFile)
	}
	if len(encoded)%2 != 0 {
		return nil, fmt.Errorf("%w: credential has an odd number of hexadecimal digits", ErrInvalidCredentialFile)
	}
	for _, character := range encoded {
		if character != byte(unicode.ToLower(rune(character))) ||
			(character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return nil, fmt.Errorf("%w: credential must be canonical lowercase hexadecimal", ErrInvalidCredentialFile)
		}
	}
	decoded := make([]byte, hex.DecodedLen(len(encoded)))
	if _, err := hex.Decode(decoded, encoded); err != nil {
		clear(decoded)
		return nil, fmt.Errorf("%w: credential must be canonical lowercase hexadecimal", ErrInvalidCredentialFile)
	}
	return decoded, nil
}

func validCredentialPath(path string) bool {
	if path == "" || len(path) > maximumCredentialPathBytes || !utf8.ValidString(path) ||
		!filepath.IsAbs(path) || filepath.Clean(path) != path || path == string(filepath.Separator) {
		return false
	}
	for _, character := range path {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func trustedCredentialDirectory(status unix.Stat_t, expectedOwnerUID uint32) bool {
	if status.Mode&unix.S_IFMT != unix.S_IFDIR || status.Uid != 0 && status.Uid != expectedOwnerUID {
		return false
	}
	if status.Mode&0o022 == 0 {
		return true
	}
	return status.Uid == 0 && status.Mode&unix.S_ISVTX != 0
}

// rootKeyFileProblem names the first rule the opened file breaks, or returns
// "" for a file that may hold a root key. A size one byte too large or odd is
// left to readPinnedRootKey, which can tell a trailing newline from an odd
// number of digits.
func rootKeyFileProblem(status unix.Stat_t, expectedOwnerUID uint32) string {
	permissions := status.Mode & 0o7777
	switch {
	case status.Mode&unix.S_IFMT != unix.S_IFREG:
		return "credential path is not a regular file"
	case status.Nlink != 1:
		return "credential file has more than one hard link"
	case status.Uid != expectedOwnerUID:
		return "credential file is not owned by the service user"
	case permissions != 0o400 && permissions != 0o600:
		return fmt.Sprintf("credential file mode is %04o; it must be 0400 or 0600", permissions)
	case status.Size < minimumEncodedRootKeyBytes || status.Size > maximumEncodedRootKeyBytes+1:
		return fmt.Sprintf("credential file holds %d bytes; a key is %d to %d hexadecimal digits", status.Size, minimumEncodedRootKeyBytes, maximumEncodedRootKeyBytes)
	}
	return ""
}

func sameCredentialFileStatus(before, after unix.Stat_t) bool {
	return before.Dev == after.Dev && before.Ino == after.Ino && before.Mode == after.Mode &&
		before.Nlink == after.Nlink && before.Uid == after.Uid && before.Gid == after.Gid &&
		before.Size == after.Size && before.Mtim == after.Mtim && before.Ctim == after.Ctim
}
