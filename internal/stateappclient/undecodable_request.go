package stateappclient

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/http"
	"strconv"

	"github.com/hancomac/circulusd/internal/canonical"
)

// ErrRequestNotDecoded reports that the state app authenticated the request
// and then could not decode its body, so it never learned the request ID. The
// returned error also carries the RemoteError for INVALID_ARGUMENT. The cause
// is a codec or limit disagreement between this client and the state app, not
// a credential problem.
var ErrRequestNotDecoded = fmt.Errorf("%w: the state app could not decode the authenticated request", ErrRemote)

// fallbackRequestID is the request ID the state-app ingress signs and returns
// when it cannot read one from the request (HOST_RPC_FALLBACK_REQUEST_ID in
// workers/state-app/src/host/rpc.ts).
const fallbackRequestID = "invalid-request"

// undecodableRequestRejection reports whether a 400 response whose signature
// does not verify under the request's own ID is the ingress's authenticated
// answer to a body it could not decode: signed with the same key over the
// same request digest under fallbackRequestID, and carrying exactly the
// INVALID_ARGUMENT failure envelope with that ID.
func undecodableRequestRejection(
	contract authenticatedIngressContract,
	keyID string,
	responseKey *[sha256.Size]byte,
	requestDigest [sha256.Size]byte,
	status int,
	contentType string,
	body []byte,
	receivedSignature []byte,
) bool {
	if status != http.StatusBadRequest {
		return false
	}
	bodyDigest := sha256.Sum256(body)
	parts := [][]byte{
		[]byte(contract.responseMACDomain), []byte(keyID), []byte(fallbackRequestID), requestDigest[:],
		[]byte(strconv.Itoa(status)), []byte(contentType), bodyDigest[:],
	}
	var frame []byte
	var lengthPrefix [4]byte
	for _, part := range parts {
		binary.BigEndian.PutUint32(lengthPrefix[:], uint32(len(part)))
		frame = append(frame, lengthPrefix[:]...)
		frame = append(frame, part...)
	}
	wantSignature := keyedDigest(responseKey[:], frame)
	if !hmac.Equal(receivedSignature, wantSignature[:]) {
		return false
	}
	decoded, err := canonical.Decode(body, canonical.Options{MaxBytes: 4096, MaxDepth: 4, MaxItems: 32})
	if err != nil {
		return false
	}
	envelope, ok := decoded.(canonical.Map)
	if !ok || len(envelope) != 6 ||
		envelope["protocol"] != hostProtocol || envelope["major"] != int64(1) || envelope["minor"] != int64(0) ||
		envelope["schemaDigest"] != contract.hostSchemaDigest || envelope["requestId"] != fallbackRequestID {
		return false
	}
	payload, ok := envelope["payload"].(canonical.Map)
	if !ok || len(payload) != 2 || payload["ok"] != false {
		return false
	}
	failure, ok := payload["error"].(canonical.Map)
	return ok && len(failure) == 2 && failure["code"] == "INVALID_ARGUMENT" &&
		failure["message"] == safeHostErrorMessages["INVALID_ARGUMENT"]
}
