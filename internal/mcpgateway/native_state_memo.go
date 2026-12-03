package mcpgateway

import (
	"crypto/sha256"
	"reflect"
	"sync/atomic"

	"github.com/hancomac/circulusd/internal/canonical"
)

// nativeEncodedMemo remembers the SHA-256 of the last aggregate encoding this
// repository produced. Those bytes came from encodeNativeState, which
// validates the state and encodes it canonically, so a transaction that reads
// exactly those bytes back needs neither the validation nor the canonical
// re-encode that bytes of unknown origin need. It holds no state: the
// aggregate is still decoded from storage in every transaction, and any other
// bytes take the full decode path.
type nativeEncodedMemo struct {
	digest atomic.Value // [sha256.Size]byte
}

func (memo *nativeEncodedMemo) remember(encoded []byte) {
	memo.digest.Store(sha256.Sum256(encoded))
}

func (memo *nativeEncodedMemo) produced(encoded []byte) bool {
	digest, found := memo.digest.Load().([sha256.Size]byte)
	return found && digest == sha256.Sum256(encoded)
}

// decodeState decodes the aggregate read inside a native transaction. Bytes
// this repository encoded itself skip the checks they already passed.
func (repository *NativeRepository) decodeState(encoded []byte) (*nativeRepositoryState, error) {
	if len(encoded) != 0 && repository.encoded.produced(encoded) {
		var w nativeRepositoryWire
		value, err := canonical.Decode(encoded, nativeStateOptions(repository.maximumBytes))
		if err == nil && nativeDecodeValue(value, reflect.ValueOf(&w).Elem()) == nil {
			return nativeStateFromWire(w), nil
		}
	}
	return decodeNativeState(encoded, repository.objectID, repository.maximumRecords, repository.maximumBytes)
}
