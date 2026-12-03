//go:build linux

package controlrpc

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	v1connect "github.com/hancomac/circulusd/api/generated/circulus/v1alpha/circulusv1alphaconnect"
	"google.golang.org/protobuf/proto"
)

const (
	maximumUnixSocketPathBytes = 107
	sessionLifetime            = 5 * time.Minute
	sessionRandomBytes         = 16
	sessionPayloadBytes        = 1 + 4 + 4 + 8 + sessionRandomBytes
	controlHTTPIOTimeout       = 5 * time.Second
	controlShutdownTimeout     = 5 * time.Second
	maximumRequestDeadline     = 5 * time.Minute
)

// ListenServer marks its socket setup failures with one of these causes, so a
// daemon can tell its operator what to fix without printing arbitrary error
// text. Test with errors.Is.
var (
	// ErrSocketDirectory: the socket path is malformed, or its directory is
	// missing, reached through a symbolic link, not owned by the server UID,
	// or writable by group or others.
	ErrSocketDirectory = errors.New("controlrpc: socket path or directory is not usable")
	// ErrSocketPathExists: something already exists at the socket path, either
	// a running instance's socket or a file left behind by a killed one.
	ErrSocketPathExists = errors.New("controlrpc: socket path already exists")
	// ErrSocketGroup: the configured socket group is invalid or the server
	// may not assign it (a non-root server must be a member).
	ErrSocketGroup = errors.New("controlrpc: socket group cannot be applied")
)

// causeError keeps err's message and adds cause to its errors.Is chain.
type causeError struct {
	cause error
	err   error
}

func (failure causeError) Error() string   { return failure.err.Error() }
func (failure causeError) Unwrap() []error { return []error{failure.cause, failure.err} }

type CapabilityProvider func(context.Context) ([]*v1.CapabilityStatus, error)

// PeerUIDAuthority grants one logical protocol role to one kernel-authenticated
// UDS peer UID. Keeping the pair explicit prevents independent UID and role
// allowlists from accidentally authorizing their Cartesian product.
type PeerUIDAuthority struct {
	UID  uint32
	Peer v1.ProtocolPeer
}

type ServerConfig struct {
	SocketPath string
	// SocketGroupGID, when set, makes the socket group-accessible: the server
	// gives it this group and mode 0660 so peers running under other UIDs can
	// reach it. Reaching the socket grants nothing by itself; every connection
	// is still admitted only for an allowlisted SO_PEERCRED UID. When nil the
	// socket stays owner-only (0600).
	SocketGroupGID     *uint32
	AllowedUIDs        []uint32
	AllowedPeers       []v1.ProtocolPeer
	PeerUIDAuthorities []PeerUIDAuthority
	ServerPeer         v1.ProtocolPeer
	Capabilities       []*v1.CapabilityStatus
	CapabilityProvider CapabilityProvider
	ReferenceWorkload  *ReferenceWorkloadService
}

type Server struct {
	socketPath string
	socketID   socketIdentity
	listener   net.Listener
	httpServer *http.Server
	handler    *controlHandler

	serveMu    sync.Mutex
	served     bool
	close      sync.Once
	closeError error
	closed     atomic.Bool

	shutdownTimeout time.Duration
}

type controlHandler struct {
	v1connect.UnimplementedControlServiceHandler
	allowedPeers map[uint32]map[v1.ProtocolPeer]struct{}
	serverPeer   v1.ProtocolPeer
	capabilities []*v1.CapabilityStatus
	provider     CapabilityProvider
	workload     *ReferenceWorkloadService
	sessionKey   [sha256.Size]byte
	sequence     atomic.Uint64
}

type peerCredential struct {
	pid int32
	uid uint32
	gid uint32
}

type peerCredentialContextKey struct{}

type credentialConn struct {
	net.Conn
	credential peerCredential
}

type credentialListener struct {
	net.Listener
	allowedUIDs map[uint32]struct{}
}

func ListenServer(config ServerConfig) (*Server, error) {
	if err := validateServerSocketPath(config.SocketPath); err != nil {
		return nil, causeError{cause: ErrSocketDirectory, err: err}
	}
	serverPeer := config.ServerPeer
	if serverPeer == v1.ProtocolPeer_PROTOCOL_PEER_UNSPECIFIED {
		serverPeer = v1.ProtocolPeer_PROTOCOL_PEER_PLATFORMD
	}
	if !isKnownPeer(serverPeer) {
		return nil, fmt.Errorf("controlrpc: server peer %d is invalid", serverPeer)
	}
	if config.ReferenceWorkload != nil && (config.ReferenceWorkload.receive == nil ||
		(serverPeer != v1.ProtocolPeer_PROTOCOL_PEER_AGENTD && serverPeer != v1.ProtocolPeer_PROTOCOL_PEER_EXECUTORD)) {
		return nil, fmt.Errorf("controlrpc: invalid reference workload server configuration")
	}

	allowedUIDs := make(map[uint32]struct{})
	allowedPeers := make(map[uint32]map[v1.ProtocolPeer]struct{})
	if len(config.PeerUIDAuthorities) != 0 {
		if len(config.AllowedUIDs) != 0 || len(config.AllowedPeers) != 0 {
			return nil, fmt.Errorf("controlrpc: configure paired peer authorities or compatibility allowlists, not both")
		}
		for _, authority := range config.PeerUIDAuthorities {
			if !isKnownPeer(authority.Peer) {
				return nil, fmt.Errorf("controlrpc: allowed peer %d is invalid", authority.Peer)
			}
			peers := allowedPeers[authority.UID]
			if peers == nil {
				peers = make(map[v1.ProtocolPeer]struct{})
				allowedPeers[authority.UID] = peers
			}
			if _, duplicate := peers[authority.Peer]; duplicate {
				return nil, fmt.Errorf("controlrpc: peer authority is duplicated")
			}
			peers[authority.Peer] = struct{}{}
			allowedUIDs[authority.UID] = struct{}{}
		}
	} else {
		if len(config.AllowedUIDs) == 0 {
			return nil, fmt.Errorf("controlrpc: allowed UID list must not be empty")
		}
		compatibilityPeers := config.AllowedPeers
		if len(compatibilityPeers) == 0 {
			compatibilityPeers = []v1.ProtocolPeer{v1.ProtocolPeer_PROTOCOL_PEER_PLATFORMCTL}
		}
		if len(config.AllowedUIDs) > 1 && len(compatibilityPeers) > 1 {
			return nil, fmt.Errorf("controlrpc: UID and peer allowlists form an ambiguous authority cross-product")
		}
		for _, uid := range config.AllowedUIDs {
			allowedUIDs[uid] = struct{}{}
			peers := allowedPeers[uid]
			if peers == nil {
				peers = make(map[v1.ProtocolPeer]struct{})
				allowedPeers[uid] = peers
			}
			for _, peer := range compatibilityPeers {
				if !isKnownPeer(peer) {
					return nil, fmt.Errorf("controlrpc: allowed peer %d is invalid", peer)
				}
				peers[peer] = struct{}{}
			}
		}
	}
	if len(allowedUIDs) == 0 {
		return nil, fmt.Errorf("controlrpc: peer authority list must not be empty")
	}
	for uid := range allowedUIDs {
		if !AllowablePeerUID(uid) {
			return nil, fmt.Errorf("controlrpc: peer UID %d cannot identify one principal", uid)
		}
	}

	capabilities, err := cloneCapabilities(config.Capabilities)
	if err != nil {
		return nil, err
	}
	if config.CapabilityProvider != nil && len(config.Capabilities) != 0 {
		return nil, fmt.Errorf("controlrpc: configure static capabilities or a provider, not both")
	}

	access := newSocketAccessPolicy(config.SocketGroupGID)
	if access.groupConfigured && access.group == math.MaxUint32 {
		return nil, causeError{cause: ErrSocketGroup, err: fmt.Errorf("controlrpc: socket group is invalid")}
	}
	if _, err := os.Lstat(config.SocketPath); err == nil {
		return nil, ErrSocketPathExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("controlrpc: inspect socket path: %w", err)
	}

	address := &net.UnixAddr{Name: config.SocketPath, Net: "unix"}
	unixListener, err := net.ListenUnix("unix", address)
	if err != nil {
		return nil, fmt.Errorf("controlrpc: listen on Unix socket: %w", err)
	}
	// The listener must not unlink by path when it closes: by then the path
	// may name the socket of a newer instance. Close and every setup failure
	// remove the path only while it still names the socket bound here.
	unixListener.SetUnlinkOnClose(false)
	bound, boundErr := inspectSocket(config.SocketPath)
	if boundErr != nil {
		_ = unixListener.Close()
		return nil, boundErr
	}
	cleanup := func() {
		_ = unixListener.Close()
		_ = removeSocketIfUnchanged(config.SocketPath, bound)
	}
	if err := os.Chmod(config.SocketPath, 0o600); err != nil {
		cleanup()
		return nil, fmt.Errorf("controlrpc: set socket permissions: %w", err)
	}
	if access.groupConfigured {
		// Change the group while the socket is still owner-only, then open it
		// to that group. A non-root server must be a member of the group.
		if err := os.Lchown(config.SocketPath, -1, int(access.group)); err != nil {
			cleanup()
			return nil, causeError{cause: ErrSocketGroup, err: fmt.Errorf("controlrpc: set socket group: %w", err)}
		}
		if err := os.Chmod(config.SocketPath, access.serverMode()); err != nil {
			cleanup()
			return nil, fmt.Errorf("controlrpc: set socket permissions: %w", err)
		}
	}
	identity, err := inspectSocket(config.SocketPath)
	if err != nil {
		cleanup()
		return nil, err
	}
	if err := access.checkServerSocket(identity); err != nil {
		cleanup()
		return nil, err
	}

	handler := &controlHandler{
		allowedPeers: allowedPeers,
		serverPeer:   serverPeer,
		capabilities: capabilities,
		provider:     config.CapabilityProvider,
		workload:     config.ReferenceWorkload,
	}
	if _, err := rand.Read(handler.sessionKey[:]); err != nil {
		cleanup()
		return nil, fmt.Errorf("controlrpc: generate session key: %w", err)
	}
	_, rpcHandler := v1connect.NewControlServiceHandler(
		handler,
		connect.WithReadMaxBytes(maximumMessageBytes),
		connect.WithSendMaxBytes(maximumMessageBytes),
	)
	_, workloadHandler := v1connect.NewReferenceWorkloadServiceHandler(handler,
		connect.WithReadMaxBytes(maximumMessageBytes), connect.WithSendMaxBytes(maximumMessageBytes))
	routeHandler := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == v1connect.ReferenceWorkloadServiceStartClaimedWorkloadProcedure {
			workloadHandler.ServeHTTP(w, request)
			return
		}
		rpcHandler.ServeHTTP(w, request)
	})
	listener := &credentialListener{Listener: unixListener, allowedUIDs: allowedUIDs}
	server := &Server{
		socketPath: config.SocketPath,
		socketID:   identity,
		listener:   listener,
		handler:    handler,
	}
	server.shutdownTimeout = controlShutdownTimeout
	server.httpServer = &http.Server{
		Handler:                      routeHandler,
		ReadTimeout:                  controlHTTPIOTimeout,
		ReadHeaderTimeout:            controlHTTPIOTimeout,
		WriteTimeout:                 maximumRequestDeadline + controlHTTPIOTimeout,
		IdleTimeout:                  30 * time.Second,
		MaxHeaderBytes:               16 << 10,
		DisableGeneralOptionsHandler: true,
		ConnContext: func(ctx context.Context, connection net.Conn) context.Context {
			credentialed, ok := connection.(*credentialConn)
			if !ok {
				return ctx
			}
			return context.WithValue(ctx, peerCredentialContextKey{}, credentialed.credential)
		},
	}
	return server, nil
}

func (server *Server) SocketPath() string {
	if server == nil {
		return ""
	}
	return server.socketPath
}

func (server *Server) Serve(ctx context.Context) error {
	if server == nil {
		return fmt.Errorf("controlrpc: server is nil")
	}
	if ctx == nil {
		return fmt.Errorf("controlrpc: serve context is nil")
	}
	server.serveMu.Lock()
	if server.served {
		server.serveMu.Unlock()
		return fmt.Errorf("controlrpc: server can only be served once")
	}
	server.served = true
	server.serveMu.Unlock()
	if server.closed.Load() {
		return server.Close()
	}

	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = server.Close()
		case <-stop:
		}
	}()
	err := server.httpServer.Serve(server.listener)
	close(stop)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return server.Close()
	}
	return err
}

func (server *Server) Close() error {
	if server == nil {
		return nil
	}
	server.close.Do(func() {
		server.closed.Store(true)
		// Take the path out of service first, so no new peer can reach a
		// server that is shutting down. A leftover socket would make the next
		// ListenServer fail, so a removal failure is reported instead of
		// exiting as if cleanup succeeded. A path that now names another
		// socket belongs to a newer instance and is left alone.
		removeError := removeSocketIfUnchanged(server.socketPath, server.socketID)
		// Stop accepting and let in-flight responses finish, then force-close
		// whatever is still running once the bound expires.
		shutdownContext, cancel := context.WithTimeout(context.Background(), server.shutdownTimeout)
		httpError := server.httpServer.Shutdown(shutdownContext)
		cancel()
		if errors.Is(httpError, context.DeadlineExceeded) {
			httpError = server.httpServer.Close()
		}
		listenerError := server.listener.Close()
		if httpError != nil && !errors.Is(httpError, net.ErrClosed) {
			server.closeError = httpError
		}
		if listenerError != nil && !errors.Is(listenerError, net.ErrClosed) {
			server.closeError = errors.Join(server.closeError, listenerError)
		}
		if removeError != nil {
			server.closeError = errors.Join(server.closeError, removeError)
		}
	})
	return server.closeError
}

func (listener *credentialListener) Accept() (net.Conn, error) {
	for {
		connection, err := listener.Listener.Accept()
		if err != nil {
			return nil, err
		}
		credential, err := socketPeerCredential(connection)
		if err != nil {
			_ = connection.Close()
			continue
		}
		if !admitPeerCredential(listener.allowedUIDs, credential) {
			_ = connection.Close()
			continue
		}
		return &credentialConn{Conn: connection, credential: credential}, nil
	}
}

// admitPeerCredential is the server's transport admission decision. Socket
// file permissions only decide who can reach the socket; the kernel-reported
// peer UID must still be explicitly allowlisted, so a group member that is not
// configured is refused.
func admitPeerCredential(allowedUIDs map[uint32]struct{}, credential peerCredential) bool {
	_, allowed := allowedUIDs[credential.uid]
	return allowed
}

func socketPeerCredential(connection net.Conn) (peerCredential, error) {
	syscallConnection, ok := connection.(syscall.Conn)
	if !ok {
		return peerCredential{}, fmt.Errorf("controlrpc: Unix connection has no syscall handle")
	}
	var (
		credential *syscall.Ucred
		optionErr  error
	)
	raw, err := syscallConnection.SyscallConn()
	if err != nil {
		return peerCredential{}, fmt.Errorf("controlrpc: get raw Unix connection: %w", err)
	}
	if err := raw.Control(func(fileDescriptor uintptr) {
		credential, optionErr = syscall.GetsockoptUcred(int(fileDescriptor), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return peerCredential{}, fmt.Errorf("controlrpc: inspect peer credential: %w", err)
	}
	if optionErr != nil {
		return peerCredential{}, fmt.Errorf("controlrpc: inspect peer credential: %w", optionErr)
	}
	if credential == nil {
		return peerCredential{}, fmt.Errorf("controlrpc: peer credential is missing")
	}
	return peerCredential{pid: credential.Pid, uid: credential.Uid, gid: credential.Gid}, nil
}

func (handler *controlHandler) Handshake(ctx context.Context, request *connect.Request[v1.HandshakeRequest]) (*connect.Response[v1.HandshakeResponse], error) {
	credential, ok := ctx.Value(peerCredentialContextKey{}).(peerCredential)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("peer credential is unavailable"))
	}
	if request == nil || request.Msg == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("handshake request is missing"))
	}
	message := request.Msg
	if hasUnknownFields(message) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("handshake request contains unknown protocol fields"))
	}
	peers := handler.allowedPeers[credential.uid]
	if _, allowed := peers[message.GetPeer()]; !allowed {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("protocol peer is not allowed"))
	}
	if !versionRangeIncludesProtocol(message.GetMinimumVersion(), message.GetMaximumVersion()) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("protocol version 1.0 is unsupported by the peer"))
	}
	if !isDescriptorDigest(message.GetDescriptorDigest()) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("protocol descriptor digest mismatch"))
	}
	if len(message.GetOneTimeNonce()) != handshakeNonceBytes {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("handshake nonce has invalid length"))
	}
	if message.GetMaximumFrameSize() < maximumMessageBytes {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("peer maximum frame size is below the required 1 MiB limit"))
	}
	session, err := handler.issueSession(credential.uid, message.GetPeer(), time.Now())
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("cannot issue protocol session"))
	}
	response := connect.NewResponse(&v1.HandshakeResponse{
		SelectedVersion:  protocolVersion(),
		FeatureBitmap:    0,
		MaximumFrameSize: maximumMessageBytes,
		DescriptorDigest: descriptorDigest(),
		ServerPeer:       handler.serverPeer,
		Status: &v1.CapabilityStatus{
			Name:         "control.protocol",
			Availability: v1.CapabilityAvailability_CAPABILITY_AVAILABILITY_AVAILABLE,
		},
		NonceProof: nonceProof(message.GetOneTimeNonce(), handler.serverPeer),
	})
	response.Header().Set(sessionHeader, session)
	return response, nil
}

func (handler *controlHandler) GetCapabilities(ctx context.Context, request *connect.Request[v1.GetCapabilitiesRequest]) (*connect.Response[v1.GetCapabilitiesResponse], error) {
	credential, ok := ctx.Value(peerCredentialContextKey{}).(peerCredential)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("peer credential is unavailable"))
	}
	if request == nil || request.Msg == nil || request.Msg.GetMeta() == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request metadata is missing"))
	}
	if hasUnknownFields(request.Msg) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request contains unknown protocol fields"))
	}
	if err := handler.verifySession(request.Header().Get(sessionHeader), credential.uid, time.Now()); err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("protocol session is invalid"))
	}
	meta := request.Msg.GetMeta()
	if len(meta.GetRequestId().GetValue()) != 16 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request ID has invalid length"))
	}
	if !isProtocolVersion(meta.GetProtocolVersion()) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("request protocol version is unsupported"))
	}
	if meta.GetDeadlineUnixMs() == 0 || meta.GetDeadlineUnixMs() > math.MaxInt64 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request deadline is missing"))
	}
	metadataDeadline := time.UnixMilli(int64(meta.GetDeadlineUnixMs()))
	now := time.Now()
	if !now.Before(metadataDeadline) {
		return nil, connect.NewError(connect.CodeDeadlineExceeded, errors.New("request deadline has expired"))
	}
	if metadataDeadline.Sub(now) > maximumRequestDeadline {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request deadline exceeds the protocol bound"))
	}
	expectedDigest, err := getCapabilitiesRequestDigest(request.Msg)
	if err != nil || !proto.Equal(expectedDigest, meta.GetRequestDigest()) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("request digest mismatch"))
	}

	providerContext, cancelProvider := context.WithDeadline(ctx, metadataDeadline)
	defer cancelProvider()
	capabilities := handler.capabilities
	if handler.provider != nil {
		capabilities, err = handler.provider(providerContext)
		if err != nil {
			return nil, providerError(err)
		}
	}
	if err := providerContext.Err(); err != nil {
		return nil, providerError(err)
	}
	capabilities, err = cloneCapabilities(capabilities)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("capability provider returned invalid data"))
	}
	requestID, ok := proto.Clone(meta.GetRequestId()).(*v1.OpaqueId)
	if !ok || requestID == nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("cannot clone request ID"))
	}
	response := &v1.GetCapabilitiesResponse{
		Meta: &v1.RpcResponseMeta{
			RequestId:        requestID,
			ServerSequence:   handler.sequence.Add(1),
			DescriptorDigest: descriptorDigest(),
		},
		Capabilities:     capabilities,
		ProtocolVersion:  protocolVersion(),
		DescriptorDigest: descriptorDigest(),
	}
	return connect.NewResponse(response), nil
}

func (handler *controlHandler) issueSession(uid uint32, peer v1.ProtocolPeer, now time.Time) (string, error) {
	payload := make([]byte, sessionPayloadBytes)
	payload[0] = 1
	binary.BigEndian.PutUint32(payload[1:5], uid)
	binary.BigEndian.PutUint32(payload[5:9], uint32(peer))
	binary.BigEndian.PutUint64(payload[9:17], uint64(now.Add(sessionLifetime).UnixMilli()))
	if _, err := rand.Read(payload[17:]); err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, handler.sessionKey[:])
	_, _ = mac.Write(payload)
	token := append(payload, mac.Sum(nil)...)
	return base64.RawURLEncoding.EncodeToString(token), nil
}

func (handler *controlHandler) verifySession(token string, uid uint32, now time.Time) error {
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != sessionPayloadBytes+sha256.Size {
		return fmt.Errorf("invalid session encoding")
	}
	payload := decoded[:sessionPayloadBytes]
	receivedMAC := decoded[sessionPayloadBytes:]
	mac := hmac.New(sha256.New, handler.sessionKey[:])
	_, _ = mac.Write(payload)
	if subtle.ConstantTimeCompare(receivedMAC, mac.Sum(nil)) != 1 || payload[0] != 1 {
		return fmt.Errorf("invalid session signature")
	}
	if binary.BigEndian.Uint32(payload[1:5]) != uid {
		return fmt.Errorf("session UID mismatch")
	}
	peer := v1.ProtocolPeer(binary.BigEndian.Uint32(payload[5:9]))
	if _, allowed := handler.allowedPeers[uid][peer]; !allowed {
		return fmt.Errorf("session peer is not allowed")
	}
	expiresAt := binary.BigEndian.Uint64(payload[9:17])
	if uint64(now.UnixMilli()) >= expiresAt {
		return fmt.Errorf("session expired")
	}
	return nil
}

func versionRangeIncludesProtocol(minimum, maximum *v1.ProtocolVersion) bool {
	if minimum == nil || maximum == nil {
		return false
	}
	minimumValue := [2]uint64{minimum.GetMajor(), minimum.GetMinor()}
	maximumValue := [2]uint64{maximum.GetMajor(), maximum.GetMinor()}
	selected := [2]uint64{1, 0}
	return compareVersion(minimumValue, selected) <= 0 && compareVersion(selected, maximumValue) <= 0
}

func compareVersion(left, right [2]uint64) int {
	if left[0] < right[0] || left[0] == right[0] && left[1] < right[1] {
		return -1
	}
	if left == right {
		return 0
	}
	return 1
}

func providerError(err error) error {
	var connectError *connect.Error
	if errors.As(err, &connectError) {
		return connectError
	}
	if errors.Is(err, context.Canceled) {
		return connect.NewError(connect.CodeCanceled, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)
	}
	return connect.NewError(connect.CodeInternal, errors.New("capability provider failed"))
}

func validateCanonicalSocketPath(path string) error {
	if path == "" || strings.IndexByte(path, 0) >= 0 || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == string(filepath.Separator) {
		return fmt.Errorf("controlrpc: socket path must be canonical and absolute")
	}
	if len(path) > maximumUnixSocketPathBytes {
		return fmt.Errorf("controlrpc: socket path exceeds Linux sockaddr limit")
	}
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return fmt.Errorf("controlrpc: resolve socket directory: %w", err)
	}
	if resolved != parent {
		return fmt.Errorf("controlrpc: socket directory contains a symbolic link")
	}
	return nil
}

func validateServerSocketPath(path string) error {
	if err := validateCanonicalSocketPath(path); err != nil {
		return err
	}
	return validateSocketDirectory(filepath.Dir(path), uint32(os.Geteuid()))
}

func validateClientSocketPath(path string, socketOwnerUID uint32) error {
	if err := validateCanonicalSocketPath(path); err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := validateSocketDirectory(directory, socketOwnerUID); err != nil {
		return err
	}
	return validateSocketAncestors(directory, socketOwnerUID, uint32(os.Geteuid()))
}

// validateSocketAncestors checks every directory above the socket directory,
// up to the filesystem root. Whoever can rename an entry in one of them can
// replace the socket directory, so each must belong to root, to the server or
// to this client, and must not let anyone else create or rename entries.
func validateSocketAncestors(directory string, serverUID, clientUID uint32) error {
	for ancestor := filepath.Dir(directory); ; ancestor = filepath.Dir(ancestor) {
		info, err := os.Lstat(ancestor)
		if err != nil {
			return fmt.Errorf("controlrpc: inspect socket path ancestor: %w", err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !info.IsDir() || !ok || stat == nil {
			return fmt.Errorf("controlrpc: socket path ancestor %q is not an inspectable directory", ancestor)
		}
		if err := checkSocketAncestor(ancestor, stat.Uid, info.Mode(), serverUID, clientUID); err != nil {
			return err
		}
		if ancestor == string(filepath.Separator) {
			return nil
		}
	}
}

// checkSocketAncestor accepts an ancestor owned by root, the server or the
// client. Group or other write access is accepted only together with the
// sticky bit, which keeps other users from renaming entries they do not own
// (as in /tmp).
func checkSocketAncestor(path string, ownerUID uint32, mode os.FileMode, serverUID, clientUID uint32) error {
	if ownerUID != 0 && ownerUID != serverUID && ownerUID != clientUID {
		return fmt.Errorf("controlrpc: socket path ancestor %q is owned by UID %d, want root, the server UID %d or this client", path, ownerUID, serverUID)
	}
	if mode.Perm()&0o022 != 0 && mode&os.ModeSticky == 0 {
		return fmt.Errorf("controlrpc: socket path ancestor %q is group or other writable without the sticky bit", path)
	}
	return nil
}

func validateSocketDirectory(path string, effectiveUID uint32) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("controlrpc: inspect socket directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("controlrpc: socket parent is not a directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return fmt.Errorf("controlrpc: socket directory identity is unavailable")
	}
	return checkSocketDirectory(stat.Uid, info.Mode().Perm(), effectiveUID)
}

// checkSocketDirectory keeps the socket parent private to the server: only the
// server UID may own it and nobody else may create or replace entries in it.
// Group or other read and search access is allowed, so that a group-accessible
// socket can be reached.
func checkSocketDirectory(ownerUID uint32, perm os.FileMode, serverUID uint32) error {
	if ownerUID != serverUID {
		return fmt.Errorf("controlrpc: socket directory is owned by UID %d, want %d", ownerUID, serverUID)
	}
	if perm&0o022 != 0 {
		return fmt.Errorf("controlrpc: socket directory is group or other writable")
	}
	return nil
}

type socketIdentity struct {
	device uint64
	inode  uint64
	uid    uint32
	gid    uint32
	perm   os.FileMode
}

// socketAccessPolicy is the filesystem access a control socket may grant:
// owner-only (0600) by default, or owner and one configured group (0660).
// Access for "other" is never allowed.
type socketAccessPolicy struct {
	groupConfigured bool
	group           uint32
}

func newSocketAccessPolicy(group *uint32) socketAccessPolicy {
	if group == nil {
		return socketAccessPolicy{}
	}
	return socketAccessPolicy{groupConfigured: true, group: *group}
}

func (policy socketAccessPolicy) serverMode() os.FileMode {
	if policy.groupConfigured {
		return 0o660
	}
	return 0o600
}

// checkServerSocket verifies that the socket the server just created carries
// exactly the configured access.
func (policy socketAccessPolicy) checkServerSocket(identity socketIdentity) error {
	if identity.perm != policy.serverMode() {
		return fmt.Errorf("controlrpc: Unix socket mode is %04o, want %04o", identity.perm, policy.serverMode())
	}
	if policy.groupConfigured && identity.gid != policy.group {
		return fmt.Errorf("controlrpc: Unix socket group is %d, want %d", identity.gid, policy.group)
	}
	return nil
}

// checkClientSocket accepts an owner-only socket, or a socket shared with the
// one group the client was configured to expect. Any other access, including
// any access for "other" and group access for an unexpected group, is refused.
func (policy socketAccessPolicy) checkClientSocket(identity socketIdentity) error {
	switch identity.perm {
	case 0o600:
		return nil
	case 0o660:
		if !policy.groupConfigured {
			return fmt.Errorf("controlrpc: Unix socket grants group access, but no socket group is expected")
		}
		if identity.gid != policy.group {
			return fmt.Errorf("controlrpc: Unix socket group is %d, want %d", identity.gid, policy.group)
		}
		return nil
	default:
		if policy.groupConfigured {
			return fmt.Errorf("controlrpc: Unix socket mode is %04o, want 0600 or 0660", identity.perm)
		}
		return fmt.Errorf("controlrpc: Unix socket mode is %04o, want 0600", identity.perm)
	}
}

// checkSocketOwner pins the socket owner to the expected server UID when the
// client was given one. Without it only a socket owned by this client's own
// UID or by root is accepted: any other owner is a server the caller never
// named, and nothing else distinguishes it from a look-alike. The parent
// directory and SO_PEERCRED checks are bound to the accepted owner.
func checkSocketOwner(identity socketIdentity, expectedServerUID *uint32, clientUID uint32) error {
	if expectedServerUID != nil {
		if identity.uid != *expectedServerUID {
			return fmt.Errorf("controlrpc: Unix socket is owned by UID %d, want %d", identity.uid, *expectedServerUID)
		}
		return nil
	}
	if identity.uid != 0 && identity.uid != clientUID {
		return fmt.Errorf("controlrpc: Unix socket is owned by UID %d, which is neither this client's UID nor root; name the expected server UID to accept it", identity.uid)
	}
	return nil
}

// checkServerPeer binds the connected server to the socket the client
// inspected: the path must still name the same socket with the same owner and
// access, and the kernel-reported peer UID must be that owner.
func checkServerPeer(before, after socketIdentity, credential peerCredential) error {
	if after != before || credential.uid != before.uid {
		return fmt.Errorf("controlrpc: Unix socket peer identity mismatch")
	}
	return nil
}

// removeSocketIfUnchanged unlinks path only while it still names the socket
// with the given device and inode. A missing path, or one that was replaced by
// another file, is not an error.
func removeSocketIfUnchanged(path string, identity socketIdentity) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("controlrpc: inspect Unix socket for removal: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || uint64(stat.Dev) != identity.device || stat.Ino != identity.inode {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("controlrpc: remove Unix socket: %w", err)
	}
	return nil
}

func inspectSocket(path string) (socketIdentity, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return socketIdentity{}, fmt.Errorf("controlrpc: inspect Unix socket: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return socketIdentity{}, fmt.Errorf("controlrpc: endpoint is not a Unix socket")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return socketIdentity{}, fmt.Errorf("controlrpc: Unix socket identity is unavailable")
	}
	return socketIdentity{
		device: uint64(stat.Dev),
		inode:  stat.Ino,
		uid:    stat.Uid,
		gid:    stat.Gid,
		perm:   info.Mode().Perm(),
	}, nil
}
