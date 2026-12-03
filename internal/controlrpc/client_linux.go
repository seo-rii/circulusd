//go:build linux

package controlrpc

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	v1connect "github.com/hancomac/circulusd/api/generated/circulus/v1alpha/circulusv1alphaconnect"
	"google.golang.org/protobuf/proto"
)

const (
	defaultRequestTimeout = 30 * time.Second
	// sessionRefreshMargin renews a cached session well before the server's
	// sessionLifetime ends. Start never retries, so it must not send a token
	// that the server may already treat as expired.
	sessionRefreshMargin = time.Minute
)

// NewClient marks a socket it refuses with one of these causes, so a command
// can tell its operator what to fix without printing arbitrary error text.
// Test with errors.Is.
var (
	// ErrClientSocketNotFound: nothing exists at the socket path.
	ErrClientSocketNotFound = errors.New("controlrpc: control socket does not exist")
	// ErrClientSocketAccess: the socket's mode or group is not one this
	// client accepts, for example a group-shared socket without an expected
	// socket group.
	ErrClientSocketAccess = errors.New("controlrpc: control socket mode or group is not accepted")
	// ErrClientServerOwner: the socket is not owned by the expected server UID.
	ErrClientServerOwner = errors.New("controlrpc: control socket is not owned by the expected server UID")
	// ErrClientSocketUntrusted: the path, the socket's owner or its directory
	// failed another of the client's checks.
	ErrClientSocketUntrusted = errors.New("controlrpc: control socket failed the client's path and ownership checks")
)

// clientSocketRefusalCause names why inspectClientSocket refused path. It
// looks at the socket again, so it reports the first failing class in the
// same order: existence, access, expected owner, everything else.
func clientSocketRefusalCause(path string, access socketAccessPolicy, serverUID *uint32) error {
	if validateCanonicalSocketPath(path) != nil {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return ErrClientSocketNotFound
		}
		return ErrClientSocketUntrusted
	}
	identity, err := inspectSocket(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrClientSocketNotFound
		}
		return ErrClientSocketUntrusted
	}
	if access.checkClientSocket(identity) != nil {
		return ErrClientSocketAccess
	}
	if serverUID != nil && identity.uid != *serverUID {
		return ErrClientServerOwner
	}
	return ErrClientSocketUntrusted
}

type ClientConfig struct {
	SocketPath         string
	Peer               v1.ProtocolPeer
	ExpectedServerPeer v1.ProtocolPeer
	// ExpectedServerUID, when set, requires the socket to be owned by this UID
	// and therefore, through SO_PEERCRED, the server to run as it. When nil
	// the socket must be owned by this client's own UID or by root.
	ExpectedServerUID *uint32
	// SocketGroupGID, when set, also accepts a socket shared with this group
	// (mode 0660). When nil only an owner-only (0600) socket is accepted.
	SocketGroupGID *uint32
}

type Client struct {
	socketPath     string
	socketAccess   socketAccessPolicy
	serverUID      *uint32
	socketIdentity socketIdentity
	peer           v1.ProtocolPeer
	serverPeer     v1.ProtocolPeer
	transport      *http.Transport
	rpc            v1connect.ControlServiceClient
	closed         atomic.Bool
	now            func() time.Time

	handshakeMu        sync.Mutex
	handshakeSession   string
	handshakeRefreshAt time.Time
	handshakeInFlight  chan struct{}
}

func NewClient(config ClientConfig) (*Client, error) {
	access := newSocketAccessPolicy(config.SocketGroupGID)
	if err := validateCanonicalSocketPath(config.SocketPath); err != nil {
		return nil, fmt.Errorf("%w: %w", clientSocketRefusalCause(config.SocketPath, access, config.ExpectedServerUID), err)
	}
	var serverUID *uint32
	if config.ExpectedServerUID != nil {
		uid := *config.ExpectedServerUID
		serverUID = &uid
	}
	identity, err := inspectClientSocket(config.SocketPath, access, serverUID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", clientSocketRefusalCause(config.SocketPath, access, serverUID), err)
	}
	peer := config.Peer
	if peer == v1.ProtocolPeer_PROTOCOL_PEER_UNSPECIFIED {
		peer = v1.ProtocolPeer_PROTOCOL_PEER_PLATFORMCTL
	}
	if !isKnownPeer(peer) {
		return nil, fmt.Errorf("controlrpc: client peer %d is invalid", peer)
	}
	serverPeer := config.ExpectedServerPeer
	if serverPeer == v1.ProtocolPeer_PROTOCOL_PEER_UNSPECIFIED {
		serverPeer = v1.ProtocolPeer_PROTOCOL_PEER_PLATFORMD
	}
	if !isKnownPeer(serverPeer) {
		return nil, fmt.Errorf("controlrpc: expected server peer %d is invalid", serverPeer)
	}

	client := &Client{
		socketPath:     config.SocketPath,
		socketAccess:   access,
		serverUID:      serverUID,
		socketIdentity: identity,
		peer:           peer,
		serverPeer:     serverPeer,
		now:            time.Now,
	}
	client.transport = &http.Transport{
		DisableCompression:  true,
		DialContext:         client.dialContext,
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}
	httpClient := &http.Client{Transport: client.transport}
	client.rpc = v1connect.NewControlServiceClient(
		httpClient,
		"http://control.invalid",
		connect.WithReadMaxBytes(maximumMessageBytes),
		connect.WithSendMaxBytes(maximumMessageBytes),
	)
	return client, nil
}

func (client *Client) GetCapabilities(ctx context.Context) (*v1.GetCapabilitiesResponse, error) {
	if client == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("control RPC client is nil"))
	}
	if ctx == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request context is nil"))
	}
	if client.closed.Load() {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("control RPC client is closed"))
	}
	requestContext, cancel := boundedRequestContext(ctx)
	defer cancel()

	session, err := client.ensureHandshake(requestContext)
	if err != nil {
		return nil, err
	}
	response, requestID, err := client.callGetCapabilities(requestContext, session)
	if connect.CodeOf(err) == connect.CodeUnauthenticated {
		client.clearHandshake(session)
		session, err = client.ensureHandshake(requestContext)
		if err != nil {
			return nil, err
		}
		response, requestID, err = client.callGetCapabilities(requestContext, session)
	}
	if err != nil {
		return nil, err
	}
	if err := validateCapabilitiesResponse(response, requestID); err != nil {
		return nil, connect.NewError(connect.CodeDataLoss, err)
	}
	cloned, ok := proto.Clone(response).(*v1.GetCapabilitiesResponse)
	if !ok || cloned == nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("cannot clone capabilities response"))
	}
	return cloned, nil
}

func (client *Client) Close() error {
	if client == nil || client.closed.Swap(true) {
		return nil
	}
	client.transport.CloseIdleConnections()
	return nil
}

func (client *Client) dialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	before, err := inspectClientSocket(client.socketPath, client.socketAccess, client.serverUID)
	if err != nil {
		return nil, err
	}
	if before != client.socketIdentity {
		return nil, fmt.Errorf("controlrpc: Unix socket identity changed")
	}
	connection, err := (&net.Dialer{}).DialContext(ctx, "unix", client.socketPath)
	if err != nil {
		return nil, err
	}
	credential, err := socketPeerCredential(connection)
	if err != nil {
		_ = connection.Close()
		return nil, err
	}
	after, err := inspectSocket(client.socketPath)
	if err == nil {
		err = checkServerPeer(before, after, credential)
	}
	if err != nil {
		_ = connection.Close()
		return nil, fmt.Errorf("controlrpc: Unix socket peer identity mismatch")
	}
	return connection, nil
}

// inspectClientSocket applies every filesystem check the client makes before
// it dials: the endpoint is a socket with acceptable access, owned by the
// expected server UID (or, when none is configured, by this client's UID or
// root), inside a directory private to that owner whose ancestors nobody else
// can rearrange.
func inspectClientSocket(path string, access socketAccessPolicy, serverUID *uint32) (socketIdentity, error) {
	identity, err := inspectSocket(path)
	if err != nil {
		return socketIdentity{}, err
	}
	if err := access.checkClientSocket(identity); err != nil {
		return socketIdentity{}, err
	}
	if err := checkSocketOwner(identity, serverUID, uint32(os.Geteuid())); err != nil {
		return socketIdentity{}, err
	}
	if err := validateClientSocketPath(path, identity.uid); err != nil {
		return socketIdentity{}, err
	}
	return identity, nil
}

func (client *Client) ensureHandshake(ctx context.Context) (string, error) {
	for {
		if client.closed.Load() {
			return "", connect.NewError(connect.CodeFailedPrecondition, errors.New("control RPC client is closed"))
		}
		client.handshakeMu.Lock()
		if client.handshakeSession != "" {
			if client.now().Before(client.handshakeRefreshAt) {
				session := client.handshakeSession
				client.handshakeMu.Unlock()
				return session, nil
			}
			client.handshakeSession = ""
		}
		if client.handshakeInFlight != nil {
			finished := client.handshakeInFlight
			client.handshakeMu.Unlock()
			select {
			case <-finished:
				continue
			case <-ctx.Done():
				return "", contextConnectError(ctx.Err())
			}
		}
		finished := make(chan struct{})
		client.handshakeInFlight = finished
		client.handshakeMu.Unlock()

		// The server stamps its expiry no earlier than this local start time.
		started := client.now()
		session, err := client.performHandshake(ctx)
		client.handshakeMu.Lock()
		if err == nil && !client.closed.Load() {
			client.handshakeSession = session
			client.handshakeRefreshAt = started.Add(sessionLifetime - sessionRefreshMargin)
		}
		client.handshakeInFlight = nil
		close(finished)
		client.handshakeMu.Unlock()
		if err != nil {
			return "", err
		}
		if client.closed.Load() {
			return "", connect.NewError(connect.CodeFailedPrecondition, errors.New("control RPC client is closed"))
		}
		return session, nil
	}
}

func (client *Client) performHandshake(ctx context.Context) (string, error) {
	nonce := make([]byte, handshakeNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", connect.NewError(connect.CodeInternal, errors.New("cannot generate handshake nonce"))
	}
	request := connect.NewRequest(&v1.HandshakeRequest{
		Peer:             client.peer,
		MinimumVersion:   protocolVersion(),
		MaximumVersion:   protocolVersion(),
		FeatureBitmap:    0,
		MaximumFrameSize: maximumMessageBytes,
		DescriptorDigest: descriptorDigest(),
		OneTimeNonce:     nonce,
	})
	response, err := client.rpc.Handshake(ctx, request)
	if err != nil {
		return "", err
	}
	if response == nil || response.Msg == nil ||
		hasUnknownFields(response.Msg) ||
		!isProtocolVersion(response.Msg.GetSelectedVersion()) ||
		response.Msg.GetServerPeer() != client.serverPeer ||
		response.Msg.GetFeatureBitmap() != 0 ||
		response.Msg.GetMaximumFrameSize() != maximumMessageBytes ||
		!isDescriptorDigest(response.Msg.GetDescriptorDigest()) ||
		response.Msg.GetStatus().GetAvailability() != v1.CapabilityAvailability_CAPABILITY_AVAILABILITY_AVAILABLE ||
		!bytes.Equal(response.Msg.GetNonceProof(), nonceProof(nonce, client.serverPeer)) {
		return "", connect.NewError(connect.CodeDataLoss, errors.New("invalid handshake response"))
	}
	session := response.Header().Get(sessionHeader)
	if session == "" || len(session) > 256 {
		return "", connect.NewError(connect.CodeDataLoss, errors.New("handshake session is missing or invalid"))
	}
	return session, nil
}

func (client *Client) callGetCapabilities(ctx context.Context, session string) (*v1.GetCapabilitiesResponse, []byte, error) {
	requestID := make([]byte, 16)
	if _, err := rand.Read(requestID); err != nil {
		return nil, nil, connect.NewError(connect.CodeInternal, errors.New("cannot generate request ID"))
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request deadline is missing"))
	}
	message := &v1.GetCapabilitiesRequest{Meta: &v1.RpcRequestMeta{
		RequestId:       &v1.OpaqueId{Value: append([]byte(nil), requestID...)},
		DeadlineUnixMs:  uint64(deadline.UnixMilli()),
		ProtocolVersion: protocolVersion(),
	}}
	digest, err := getCapabilitiesRequestDigest(message)
	if err != nil {
		return nil, nil, connect.NewError(connect.CodeInternal, errors.New("cannot digest capabilities request"))
	}
	message.Meta.RequestDigest = digest
	request := connect.NewRequest(message)
	request.Header().Set(sessionHeader, session)
	response, err := client.rpc.GetCapabilities(ctx, request)
	if err != nil {
		return nil, requestID, err
	}
	if response == nil {
		return nil, requestID, connect.NewError(connect.CodeDataLoss, errors.New("capabilities response is missing"))
	}
	return response.Msg, requestID, nil
}

func (client *Client) clearHandshake(session string) {
	client.handshakeMu.Lock()
	if client.handshakeSession == session {
		client.handshakeSession = ""
	}
	client.handshakeMu.Unlock()
}

func validateCapabilitiesResponse(response *v1.GetCapabilitiesResponse, requestID []byte) error {
	if response == nil || response.GetMeta() == nil {
		return errors.New("capabilities response metadata is missing")
	}
	if hasUnknownFields(response) {
		return errors.New("capabilities response contains unknown protocol fields")
	}
	if !bytes.Equal(response.GetMeta().GetRequestId().GetValue(), requestID) {
		return errors.New("capabilities response request ID mismatch")
	}
	if response.GetMeta().GetServerSequence() == 0 {
		return errors.New("capabilities response server sequence is zero")
	}
	if !isProtocolVersion(response.GetProtocolVersion()) {
		return errors.New("capabilities response protocol version mismatch")
	}
	if !isDescriptorDigest(response.GetMeta().GetDescriptorDigest()) ||
		!isDescriptorDigest(response.GetDescriptorDigest()) ||
		!proto.Equal(response.GetMeta().GetDescriptorDigest(), response.GetDescriptorDigest()) {
		return errors.New("capabilities response descriptor digest mismatch")
	}
	for index, capability := range response.GetCapabilities() {
		if capability == nil {
			return fmt.Errorf("capabilities response item %d is nil", index)
		}
	}
	return nil
}

func contextConnectError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)
	}
	if errors.Is(err, context.Canceled) {
		return connect.NewError(connect.CodeCanceled, context.Canceled)
	}
	return err
}

// boundedRequestContext gives a request the default deadline when the caller
// set none and clamps a longer caller deadline to the protocol bound, so the
// metadata deadline derived from it is never rejected by the server, which
// refuses only deadlines strictly beyond maximumRequestDeadline.
func boundedRequestContext(ctx context.Context) (context.Context, context.CancelFunc) {
	now := time.Now()
	deadline, ok := ctx.Deadline()
	if !ok {
		return context.WithDeadline(ctx, now.Add(defaultRequestTimeout))
	}
	if maximum := now.Add(maximumRequestDeadline); deadline.After(maximum) {
		return context.WithDeadline(ctx, maximum)
	}
	return ctx, func() {}
}
