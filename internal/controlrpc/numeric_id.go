package controlrpc

import (
	"fmt"
	"math"
	"strconv"
)

// OptionalNumericID is a flag.Value for one optional numeric UID or GID, such
// as a control socket group or an expected server UID. It accepts a canonical
// unsigned decimal below 4294967295, the kernel's "no ID" value, and may be
// given at most once.
type OptionalNumericID struct {
	value uint32
	set   bool
}

func (id *OptionalNumericID) String() string {
	if id == nil || !id.set {
		return ""
	}
	return strconv.FormatUint(uint64(id.value), 10)
}

func (id *OptionalNumericID) Set(raw string) error {
	if id.set {
		return fmt.Errorf("numeric ID may only be supplied once")
	}
	parsed, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || strconv.FormatUint(parsed, 10) != raw || parsed == math.MaxUint32 {
		return fmt.Errorf("numeric ID must be a canonical unsigned 32-bit integer below 4294967295")
	}
	id.value = uint32(parsed)
	id.set = true
	return nil
}

// Value returns a fresh copy of the ID, or nil when it was not given.
func (id *OptionalNumericID) Value() *uint32 {
	if id == nil || !id.set {
		return nil
	}
	value := id.value
	return &value
}

// overflowUID is the kernel's default overflow UID. SO_PEERCRED reports it for
// every peer whose real UID has no mapping in the reader's user namespace, so
// it does not identify one principal.
const overflowUID = 65534

// AllowablePeerUID reports whether a peer UID may be granted control socket
// authority. It refuses 4294967295, the kernel's "no ID" value, and 65534, the
// overflow UID that any process in an unmapped user namespace appears as.
func AllowablePeerUID(uid uint32) bool {
	return uid != math.MaxUint32 && uid != overflowUID
}
