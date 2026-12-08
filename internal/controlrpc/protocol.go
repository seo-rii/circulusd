// Package controlrpc is the private Connect transport for the daemon control
// sockets. A Server serves ControlService (Handshake and GetCapabilities from
// api/proto/circulus/v1alpha) on one Unix socket. On agentd and executord
// sockets it can also serve the reference-only ReferenceWorkloadService, but
// no command enables it.
//
// The server authenticates each connection by its SO_PEERCRED UID and allows
// that UID only the protocol roles configured for it. The socket is owner-only
// (0600) unless the server is given a socket group, which makes it 0660 so
// peers under other UIDs can reach it; the UID check still decides admission.
// A client accepts group access only for the group it expects. It accepts a
// socket owned by the server UID it was told to expect, or else only one owned
// by its own UID or root, and it refuses a socket path whose ancestors another
// user could rearrange. Handshake requires the
// peer to support protocol version 1.0, the same descriptor digest and a
// 32-byte client nonce. It returns a nonce proof and an HMAC-signed session
// token, bound to the peer UID and role, that expires after five minutes.
// Messages are limited to 1 MiB.
//
// platformd, platformd-dev, and the agentd and executord shells (package
// daemonshell) run servers. platformctl capabilities and platformctl doctor
// (package doctoruds) are clients.
package controlrpc

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	descriptorSHA256    = "9cea3ac7d4b18584231bc05240b43f783da9519b53d1faef4337f3b46d7d82b9"
	maximumMessageBytes = 1 << 20
	handshakeNonceBytes = 32
	sessionHeader       = "Circulus-Protocol-Session"

	requestDigestDomain = "circulusd.controlrpc.GetCapabilities.v1\x00"
	nonceProofDomain    = "circulusd.controlrpc.HandshakeNonce.v1\x00"
)

func protocolVersion() *v1.ProtocolVersion {
	return &v1.ProtocolVersion{Major: 1, Minor: 0}
}

func descriptorDigest() *v1.Digest {
	value, err := hex.DecodeString(descriptorSHA256)
	if err != nil {
		panic("controlrpc: invalid compiled descriptor digest")
	}
	return &v1.Digest{
		Algorithm: v1.DigestAlgorithm_DIGEST_ALGORITHM_SHA256,
		Value:     value,
	}
}

func sha256Digest(payload []byte) *v1.Digest {
	digest := sha256.Sum256(payload)
	return &v1.Digest{
		Algorithm: v1.DigestAlgorithm_DIGEST_ALGORITHM_SHA256,
		Value:     append([]byte(nil), digest[:]...),
	}
}

func getCapabilitiesRequestDigest(request *v1.GetCapabilitiesRequest) (*v1.Digest, error) {
	if request == nil {
		return nil, fmt.Errorf("controlrpc: capabilities request is nil")
	}
	cloned, ok := proto.Clone(request).(*v1.GetCapabilitiesRequest)
	if !ok || cloned == nil {
		return nil, fmt.Errorf("controlrpc: cannot clone capabilities request")
	}
	if cloned.Meta != nil {
		cloned.Meta.RequestDigest = nil
	}
	wire, err := (proto.MarshalOptions{Deterministic: true}).Marshal(cloned)
	if err != nil {
		return nil, fmt.Errorf("controlrpc: marshal capabilities request: %w", err)
	}
	payload := make([]byte, 0, len(requestDigestDomain)+len(wire))
	payload = append(payload, requestDigestDomain...)
	payload = append(payload, wire...)
	return sha256Digest(payload), nil
}

func nonceProof(nonce []byte, serverPeer v1.ProtocolPeer) []byte {
	descriptor := descriptorDigest().GetValue()
	payload := make([]byte, 0, len(nonceProofDomain)+len(descriptor)+4+len(nonce))
	payload = append(payload, nonceProofDomain...)
	payload = append(payload, descriptor...)
	var encodedPeer [4]byte
	binary.BigEndian.PutUint32(encodedPeer[:], uint32(serverPeer))
	payload = append(payload, encodedPeer[:]...)
	payload = append(payload, nonce...)
	digest := sha256.Sum256(payload)
	return append([]byte(nil), digest[:]...)
}

func isProtocolVersion(version *v1.ProtocolVersion) bool {
	return version != nil && version.GetMajor() == 1 && version.GetMinor() == 0
}

func isDescriptorDigest(digest *v1.Digest) bool {
	expected := descriptorDigest()
	return digest != nil &&
		digest.GetAlgorithm() == v1.DigestAlgorithm_DIGEST_ALGORITHM_SHA256 &&
		bytes.Equal(digest.GetValue(), expected.GetValue())
}

func cloneCapabilities(capabilities []*v1.CapabilityStatus) ([]*v1.CapabilityStatus, error) {
	cloned := make([]*v1.CapabilityStatus, len(capabilities))
	for index, capability := range capabilities {
		if capability == nil {
			return nil, fmt.Errorf("controlrpc: capability %d is nil", index)
		}
		if hasUnknownFields(capability) {
			return nil, fmt.Errorf("controlrpc: capability %d contains unknown protocol fields", index)
		}
		copy, ok := proto.Clone(capability).(*v1.CapabilityStatus)
		if !ok || copy == nil {
			return nil, fmt.Errorf("controlrpc: cannot clone capability %d", index)
		}
		cloned[index] = copy
	}
	return cloned, nil
}

func hasUnknownFields(message proto.Message) bool {
	if message == nil {
		return false
	}
	return reflectMessageHasUnknownFields(message.ProtoReflect())
}

func reflectMessageHasUnknownFields(message protoreflect.Message) bool {
	if len(message.GetUnknown()) != 0 {
		return true
	}
	found := false
	message.Range(func(descriptor protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		if descriptor.IsMap() {
			if descriptor.MapValue().Kind() != protoreflect.MessageKind && descriptor.MapValue().Kind() != protoreflect.GroupKind {
				return true
			}
			value.Map().Range(func(_ protoreflect.MapKey, item protoreflect.Value) bool {
				if reflectMessageHasUnknownFields(item.Message()) {
					found = true
					return false
				}
				return true
			})
			return !found
		}
		if descriptor.IsList() {
			if descriptor.Kind() != protoreflect.MessageKind && descriptor.Kind() != protoreflect.GroupKind {
				return true
			}
			list := value.List()
			for index := 0; index < list.Len(); index++ {
				if reflectMessageHasUnknownFields(list.Get(index).Message()) {
					found = true
					return false
				}
			}
			return true
		}
		if descriptor.Kind() == protoreflect.MessageKind || descriptor.Kind() == protoreflect.GroupKind {
			found = reflectMessageHasUnknownFields(value.Message())
			return !found
		}
		return true
	})
	return found
}

func isKnownPeer(peer v1.ProtocolPeer) bool {
	switch peer {
	case v1.ProtocolPeer_PROTOCOL_PEER_PLATFORMD,
		v1.ProtocolPeer_PROTOCOL_PEER_AGENTD,
		v1.ProtocolPeer_PROTOCOL_PEER_EXECUTORD,
		v1.ProtocolPeer_PROTOCOL_PEER_SANDBOXD,
		v1.ProtocolPeer_PROTOCOL_PEER_PLATFORMCTL,
		v1.ProtocolPeer_PROTOCOL_PEER_STATE_APP,
		v1.ProtocolPeer_PROTOCOL_PEER_SESSION_HOST:
		return true
	default:
		return false
	}
}
