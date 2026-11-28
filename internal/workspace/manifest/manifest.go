// Package manifest validates and canonically encodes the logical workspace
// filesystem described by SPEC.md section 17.4.
package manifest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hancomac/circulusd/internal/canonical"
)

const (
	// MaxComponentBytes is the maximum UTF-8 byte length of a canonical path
	// component.
	MaxComponentBytes = 255

	// MaxPathBytes is the maximum UTF-8 byte length of a canonical workspace
	// path.
	MaxPathBytes = 4096

	// MaxFileSize is the largest exact integer shared by the Go and TypeScript
	// deterministic-CBOR implementations.
	MaxFileSize int64 = 9_007_199_254_740_991

	rootDigestDomain     = "circulusd.workspace.manifest.root"
	maxSymlinkExpansions = 40
)

var (
	// ErrInvalidPath identifies a malformed or out-of-bounds workspace path.
	ErrInvalidPath = errors.New("invalid workspace path")

	// ErrPathCollision identifies entries whose paths are identical after NFC
	// normalization.
	ErrPathCollision = errors.New("canonical workspace path collision")

	// ErrInvalidEntry identifies invalid type-specific metadata or an unsafe
	// symlink target.
	ErrInvalidEntry = errors.New("invalid workspace entry")

	// ErrInvalidSymlink identifies an invalid symlink entry or an unsafe
	// symlink target. It wraps ErrInvalidEntry and has the same text, so
	// errors.Is matches both and messages are unchanged.
	ErrInvalidSymlink = fmt.Errorf("%w", ErrInvalidEntry)

	// ErrInvalidTree identifies a missing or non-directory parent entry.
	ErrInvalidTree = errors.New("invalid workspace tree")
)

// EntryType is a durable workspace entry kind.
type EntryType string

const (
	File      EntryType = "file"
	Directory EntryType = "directory"
	Symlink   EntryType = "symlink"
)

// Entry is one entry in the expanded flat logical representation. The root is
// implicit and therefore is not represented by an empty Path entry.
//
// File entries require a non-negative Size and a canonical lowercase
// sha256:<hex> ContentDigest. Directory and symlink entries require Size zero
// and no ContentDigest. Only the low nine POSIX permission bits are accepted;
// they are normalized to portable file, directory, and symlink modes.
type Entry struct {
	Path          string
	Type          EntryType
	Mode          uint32
	Size          int64
	ContentDigest string
	SymlinkTarget string
}

// normalizeNFC returns canonical.NormalizeNFC(text). Canonicalize cannot call
// it directly because a local variable there shadows the package name.
func normalizeNFC(text string) (string, error) {
	return canonical.NormalizeNFC(text)
}

// Canonicalize returns a validated, NFC-normalized, bytewise path-sorted copy
// of entries. It also validates that every non-root entry has an explicitly
// represented directory parent. The input slice and its entries are not
// modified.
func Canonicalize(entries []Entry) ([]Entry, error) {
	canonical := make([]Entry, len(entries))
	kinds := make(map[string]EntryType, len(entries))

	for i, entry := range entries {
		if !utf8.ValidString(entry.Path) {
			return nil, fmt.Errorf("%w: entry %d is not valid UTF-8", ErrInvalidPath, i)
		}

		normalizedPath, err := normalizeNFC(entry.Path)
		if err != nil {
			return nil, fmt.Errorf("%w: entry %d has no verifiable NFC form: %v", ErrInvalidPath, i, err)
		}
		entry.Path = normalizedPath
		if entry.Path == "" {
			return nil, fmt.Errorf("%w: entry %d is empty", ErrInvalidPath, i)
		}
		if strings.HasPrefix(entry.Path, "/") {
			return nil, fmt.Errorf("%w: %q is absolute", ErrInvalidPath, entry.Path)
		}
		if strings.IndexByte(entry.Path, 0) >= 0 {
			return nil, fmt.Errorf("%w: %q contains NUL", ErrInvalidPath, entry.Path)
		}
		if len(entry.Path) > MaxPathBytes {
			return nil, fmt.Errorf(
				"%w: %q is %d bytes; maximum is %d",
				ErrInvalidPath,
				entry.Path,
				len(entry.Path),
				MaxPathBytes,
			)
		}

		for _, component := range strings.Split(entry.Path, "/") {
			if component == "" || component == "." || component == ".." {
				return nil, fmt.Errorf(
					"%w: %q contains forbidden component %q",
					ErrInvalidPath,
					entry.Path,
					component,
				)
			}
			if len(component) > MaxComponentBytes {
				return nil, fmt.Errorf(
					"%w: component %q is %d bytes; maximum is %d",
					ErrInvalidPath,
					component,
					len(component),
					MaxComponentBytes,
				)
			}
			for _, character := range component {
				if unicode.IsControl(character) {
					return nil, fmt.Errorf("%w: %q contains a control character", ErrInvalidPath, entry.Path)
				}
			}
		}

		if _, exists := kinds[entry.Path]; exists {
			return nil, fmt.Errorf("%w: %q", ErrPathCollision, entry.Path)
		}
		if entry.Mode&^uint32(0o777) != 0 {
			return nil, fmt.Errorf(
				"%w: %q mode %#o contains unsupported bits",
				ErrInvalidEntry,
				entry.Path,
				entry.Mode,
			)
		}

		switch entry.Type {
		case File:
			if entry.Size < 0 || entry.Size > MaxFileSize {
				return nil, fmt.Errorf(
					"%w: file %q size %d is outside 0..%d",
					ErrInvalidEntry,
					entry.Path,
					entry.Size,
					MaxFileSize,
				)
			}
			if entry.SymlinkTarget != "" {
				return nil, fmt.Errorf("%w: file %q has a symlink target", ErrInvalidEntry, entry.Path)
			}
			if len(entry.ContentDigest) != len("sha256:")+sha256.Size*2 ||
				!strings.HasPrefix(entry.ContentDigest, "sha256:") ||
				entry.ContentDigest != strings.ToLower(entry.ContentDigest) {
				return nil, fmt.Errorf(
					"%w: file %q has a non-canonical SHA-256 digest",
					ErrInvalidEntry,
					entry.Path,
				)
			}
			digestBytes, err := hex.DecodeString(strings.TrimPrefix(entry.ContentDigest, "sha256:"))
			if err != nil || len(digestBytes) != sha256.Size {
				return nil, fmt.Errorf(
					"%w: file %q has a malformed SHA-256 digest",
					ErrInvalidEntry,
					entry.Path,
				)
			}
			if entry.Mode&0o111 == 0 {
				entry.Mode = 0o644
			} else {
				entry.Mode = 0o755
			}

		case Directory:
			if entry.Size != 0 || entry.ContentDigest != "" || entry.SymlinkTarget != "" {
				return nil, fmt.Errorf(
					"%w: directory %q contains file or symlink metadata",
					ErrInvalidEntry,
					entry.Path,
				)
			}
			entry.Mode = 0o755

		case Symlink:
			if entry.Size != 0 || entry.ContentDigest != "" {
				return nil, fmt.Errorf(
					"%w: symlink %q contains file metadata",
					ErrInvalidSymlink,
					entry.Path,
				)
			}
			if !utf8.ValidString(entry.SymlinkTarget) {
				return nil, fmt.Errorf(
					"%w: symlink %q target is not valid UTF-8",
					ErrInvalidSymlink,
					entry.Path,
				)
			}

			normalizedTarget, err := normalizeNFC(entry.SymlinkTarget)
			if err != nil {
				return nil, fmt.Errorf(
					"%w: symlink %q target has no verifiable NFC form: %v",
					ErrInvalidSymlink,
					entry.Path,
					err,
				)
			}
			entry.SymlinkTarget = normalizedTarget
			if entry.SymlinkTarget == "" ||
				strings.IndexByte(entry.SymlinkTarget, 0) >= 0 ||
				path.IsAbs(entry.SymlinkTarget) {
				return nil, fmt.Errorf(
					"%w: symlink %q target %q is not a safe relative path",
					ErrInvalidSymlink,
					entry.Path,
					entry.SymlinkTarget,
				)
			}
			if len(entry.SymlinkTarget) > MaxPathBytes {
				return nil, fmt.Errorf(
					"%w: symlink %q target is longer than %d bytes",
					ErrInvalidSymlink,
					entry.Path,
					MaxPathBytes,
				)
			}
			for _, component := range strings.Split(entry.SymlinkTarget, "/") {
				if component != "." && component != ".." && len(component) > MaxComponentBytes {
					return nil, fmt.Errorf(
						"%w: symlink %q target component %q is longer than %d bytes",
						ErrInvalidSymlink,
						entry.Path,
						component,
						MaxComponentBytes,
					)
				}
				for _, character := range component {
					if unicode.IsControl(character) {
						return nil, fmt.Errorf("%w: symlink %q target contains a control character", ErrInvalidSymlink, entry.Path)
					}
				}
			}

			// The parent is a real directory, so a leading current-directory
			// prefix is redundant. Interior dots, parents, and trailing slashes
			// must remain: the filesystem resolves symlinks and checks directory
			// existence before consuming subsequent components.
			for strings.HasPrefix(entry.SymlinkTarget, "./") {
				entry.SymlinkTarget = strings.TrimLeft(entry.SymlinkTarget[2:], "/")
			}
			if entry.SymlinkTarget == "" {
				entry.SymlinkTarget = "."
			}

			// Retain the lexical containment boundary for unresolved targets;
			// the complete graph is checked below for indirect escapes as well.
			resolvedTarget := path.Clean(path.Join(path.Dir(entry.Path), entry.SymlinkTarget))
			if resolvedTarget == ".." || strings.HasPrefix(resolvedTarget, "../") {
				return nil, fmt.Errorf(
					"%w: symlink %q target %q escapes the workspace",
					ErrInvalidSymlink,
					entry.Path,
					entry.SymlinkTarget,
				)
			}
			entry.Mode = 0o777

		default:
			return nil, fmt.Errorf(
				"%w: %q has unsupported type %q",
				ErrInvalidEntry,
				entry.Path,
				entry.Type,
			)
		}

		kinds[entry.Path] = entry.Type
		canonical[i] = entry
	}

	sort.Slice(canonical, func(i, j int) bool {
		return canonical[i].Path < canonical[j].Path
	})

	for _, entry := range canonical {
		separator := strings.LastIndexByte(entry.Path, '/')
		if separator < 0 {
			continue
		}

		parent := entry.Path[:separator]
		parentType, exists := kinds[parent]
		if !exists {
			return nil, fmt.Errorf(
				"%w: %q is missing parent directory %q",
				ErrInvalidTree,
				entry.Path,
				parent,
			)
		}
		if parentType != Directory {
			return nil, fmt.Errorf(
				"%w: parent %q of %q is %q, not a directory",
				ErrInvalidTree,
				parent,
				entry.Path,
				parentType,
			)
		}
	}

	if err := validateSymlinkTraversal(canonical); err != nil {
		return nil, err
	}

	return canonical, nil
}

// validateSymlinkTraversal follows each link before processing its suffix,
// including '..'. Missing and non-directory components stop real resolution;
// their original target spelling is retained so dangling links stay dangling.
// The expansion limit bounds cycles.
func validateSymlinkTraversal(entries []Entry) error {
	traversal := newSymlinkTraversal(entries)
	for index, entry := range entries {
		if entry.Type != Symlink {
			continue
		}
		switch traversal.resolve(index + 1) {
		case linkEscapes:
			return fmt.Errorf("%w: symlink %q target escapes through symlink traversal", ErrInvalidSymlink, entry.Path)
		case linkExceeds:
			return fmt.Errorf("%w: symlink %q exceeds %d link expansions", ErrInvalidSymlink, entry.Path, maxSymlinkExpansions)
		case linkOverBudget:
			return fmt.Errorf("%w: symlink %q exceeds the symlink traversal work budget", ErrInvalidSymlink, entry.Path)
		}
	}
	return nil
}

// linkState is the memoized outcome of resolving one link's own target.
type linkState uint8

const (
	linkUnresolved linkState = iota
	linkResolving
	linkDirectory
	linkTerminal
	linkEscapes
	linkExceeds
	linkOverBudget
)

// traversalNode is one canonical entry; node zero is the implicit root.
type traversalNode struct {
	parent     int
	kind       EntryType
	target     string
	state      linkState
	expansions int
	directory  int
}

type traversalChild struct {
	parent int
	name   string
}

// traversalFrame resolves one link's target from the link's parent directory.
type traversalFrame struct {
	link       int
	directory  int
	offset     int
	expansions int
}

// symlinkTraversal resolves the links of one canonical manifest.
//
// A link's target is always resolved from the link's parent directory, so its
// outcome does not depend on how the link was reached. Each link is resolved
// once and memoized as the directory it reaches or the outcome it stops at,
// together with the expansions it consumed. Expansions only accumulate, so a
// traversal reusing that result exceeds the limit exactly when replaying the
// link would. Every target component is therefore read at most once, and
// lookups use node ids rather than rebuilt paths; the work budget fails
// closed should that invariant ever break.
type symlinkTraversal struct {
	nodes    []traversalNode
	children map[traversalChild]int
	stack    []traversalFrame
	steps    int
	budget   int
}

// newSymlinkTraversal indexes entries, which must be sorted with every parent
// present as a directory, as nodes one through len(entries).
func newSymlinkTraversal(entries []Entry) *symlinkTraversal {
	traversal := &symlinkTraversal{
		nodes:    make([]traversalNode, len(entries)+1),
		children: make(map[traversalChild]int, len(entries)),
	}
	traversal.nodes[0].kind = Directory
	ids := make(map[string]int, len(entries))
	for index, entry := range entries {
		node := index + 1
		parent, name := 0, entry.Path
		if separator := strings.LastIndexByte(entry.Path, '/'); separator >= 0 {
			parent, name = ids[entry.Path[:separator]], entry.Path[separator+1:]
		}
		ids[entry.Path] = node
		traversal.children[traversalChild{parent: parent, name: name}] = node
		traversal.nodes[node] = traversalNode{parent: parent, kind: entry.Type, target: entry.SymlinkTarget}
		if entry.Type == Symlink {
			traversal.budget += strings.Count(entry.SymlinkTarget, "/") + 1
		}
	}
	return traversal
}

// resolve returns the outcome of the link node's own target, first resolving
// every link that the target reaches.
func (traversal *symlinkTraversal) resolve(node int) linkState {
	nodes := traversal.nodes
	if nodes[node].state == linkUnresolved {
		nodes[node].state = linkResolving
		traversal.stack = append(traversal.stack, traversalFrame{link: node, directory: nodes[node].parent, expansions: 1})
	}
	for len(traversal.stack) > 0 {
		frame := &traversal.stack[len(traversal.stack)-1]
		target := nodes[frame.link].target
		state := linkResolving
		if frame.offset > len(target) {
			state = linkDirectory
		} else {
			if traversal.steps++; traversal.steps > traversal.budget {
				return linkOverBudget
			}
			end := strings.IndexByte(target[frame.offset:], '/')
			if end < 0 {
				end = len(target)
			} else {
				end += frame.offset
			}
			component := target[frame.offset:end]
			frame.offset = end + 1
			switch component {
			case "", ".":
			case "..":
				if frame.directory == 0 {
					state = linkEscapes
				} else {
					frame.directory = nodes[frame.directory].parent
				}
			default:
				child, exists := traversal.children[traversalChild{parent: frame.directory, name: component}]
				switch {
				case !exists || nodes[child].kind == File:
					// A regular file can terminate the target; any remaining suffix
					// fails with ENOTDIR. An absent entry fails with ENOENT. Neither
					// case can traverse another component or escape this snapshot.
					state = linkTerminal
				case nodes[child].kind == Directory:
					frame.directory = child
				case nodes[child].state == linkUnresolved:
					nodes[child].state = linkResolving
					traversal.stack = append(traversal.stack, traversalFrame{link: child, directory: nodes[child].parent, expansions: 1})
				case nodes[child].state == linkResolving:
					// The link's own target reaches the link again before any
					// outcome, so expanding it never terminates.
					state = linkExceeds
				default:
					state = frame.follow(&nodes[child])
				}
			}
		}
		for state != linkResolving {
			link := &nodes[frame.link]
			link.state, link.expansions, link.directory = state, frame.expansions, frame.directory
			traversal.stack = traversal.stack[:len(traversal.stack)-1]
			if len(traversal.stack) == 0 {
				break
			}
			frame = &traversal.stack[len(traversal.stack)-1]
			state = frame.follow(link)
		}
	}
	return nodes[node].state
}

// follow continues frame past a link whose own resolution is known.
func (frame *traversalFrame) follow(link *traversalNode) linkState {
	if link.state == linkExceeds {
		return linkExceeds
	}
	frame.expansions += link.expansions
	if frame.expansions > maxSymlinkExpansions {
		return linkExceeds
	}
	if link.state == linkDirectory {
		frame.directory = link.directory
		return linkResolving
	}
	return link.state
}

// Validate checks the expanded flat representation and its logical tree
// semantics without returning the normalized copy.
func Validate(entries []Entry) error {
	_, err := Canonicalize(entries)
	return err
}

// MarshalCanonical encodes the canonical expanded representation as
// deterministic CBOR. The version-1 schema is a two-element array containing
// the unsigned schema version and an array of entries. Every entry is encoded
// as [path, type-code, mode, size-or-null, digest-or-null, target-or-null].
//
// The schema contains no maps, floating-point values, or indefinite-length
// items. Array/text lengths and unsigned integers use the shortest RFC 8949
// representation.
func MarshalCanonical(entries []Entry) ([]byte, error) {
	manifest, err := NewCanonical(entries)
	if err != nil {
		return nil, err
	}
	return manifest.MarshalCanonical()
}

// RootDigest returns the ADR-006 structured SHA-256 digest of the deterministic
// CBOR representation. Its textual form is sha256:<lowercase hex>.
func RootDigest(entries []Entry) (string, error) {
	manifest, err := NewCanonical(entries)
	if err != nil {
		return "", err
	}
	return manifest.RootDigest()
}

// Canonical is an entry list that Canonicalize has validated. Its methods
// encode and digest it without validating it again.
type Canonical struct {
	entries []Entry
}

// NewCanonical canonicalizes entries once for callers that need more than one
// of the canonical entries, MarshalCanonical and RootDigest.
func NewCanonical(entries []Entry) (Canonical, error) {
	canonicalEntries, err := Canonicalize(entries)
	if err != nil {
		return Canonical{}, err
	}
	return Canonical{entries: canonicalEntries}, nil
}

// Entries returns a copy of the canonical entries, like Canonicalize.
func (manifest Canonical) Entries() []Entry {
	entries := make([]Entry, len(manifest.entries))
	copy(entries, manifest.entries)
	return entries
}

// MarshalCanonical returns the same bytes as the package-level
// MarshalCanonical.
func (manifest Canonical) MarshalCanonical() ([]byte, error) {
	return canonical.Encode(manifestValue(manifest.entries), canonical.DefaultOptions())
}

// RootDigest returns the same digest as the package-level RootDigest.
func (manifest Canonical) RootDigest() (string, error) {
	return canonical.StructuredDigest(rootDigestDomain, 1, manifestValue(manifest.entries))
}

func manifestValue(entries []Entry) canonical.Array {
	encodedEntries := make(canonical.Array, 0, len(entries))
	for _, entry := range entries {
		var typeCode int64
		switch entry.Type {
		case File:
			typeCode = 0
		case Directory:
			typeCode = 1
		case Symlink:
			typeCode = 2
		}

		var size canonical.Value
		if entry.Type == File {
			size = entry.Size
		}
		var digest canonical.Value
		if entry.ContentDigest == "" {
			digest = nil
		} else {
			digest = entry.ContentDigest
		}
		var target canonical.Value
		if entry.SymlinkTarget == "" {
			target = nil
		} else {
			target = entry.SymlinkTarget
		}
		encodedEntries = append(encodedEntries, canonical.Array{
			entry.Path,
			typeCode,
			int64(entry.Mode),
			size,
			digest,
			target,
		})
	}
	return canonical.Array{int64(1), encodedEntries}
}
