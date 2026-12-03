//go:build linux

package controlrpc

import (
	"context"
	"errors"
	"math"
	"os"
	"syscall"
	"testing"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
)

func TestClientSocketAccessPolicyRefusesOtherAndUnexpectedGroupAccess(t *testing.T) {
	const (
		group      = uint32(4100)
		otherGroup = uint32(4101)
	)
	configured := newSocketAccessPolicy(func() *uint32 { value := group; return &value }())
	ownerOnly := newSocketAccessPolicy(nil)
	tests := []struct {
		name   string
		policy socketAccessPolicy
		perm   os.FileMode
		gid    uint32
		accept bool
	}{
		{name: "default owner-only", policy: ownerOnly, perm: 0o600, gid: otherGroup, accept: true},
		{name: "default refuses group access", policy: ownerOnly, perm: 0o660, gid: group},
		{name: "default refuses other access", policy: ownerOnly, perm: 0o606, gid: group},
		{name: "default refuses execute bits", policy: ownerOnly, perm: 0o700, gid: group},
		{name: "group owner-only", policy: configured, perm: 0o600, gid: otherGroup, accept: true},
		{name: "configured group", policy: configured, perm: 0o660, gid: group, accept: true},
		{name: "unexpected group", policy: configured, perm: 0o660, gid: otherGroup},
		{name: "group plus other", policy: configured, perm: 0o666, gid: group},
		{name: "other only", policy: configured, perm: 0o606, gid: group},
		{name: "group read only", policy: configured, perm: 0o640, gid: group},
		{name: "group write only", policy: configured, perm: 0o620, gid: group},
		{name: "world", policy: configured, perm: 0o777, gid: group},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.policy.checkClientSocket(socketIdentity{uid: 1000, gid: test.gid, perm: test.perm})
			if test.accept && err != nil {
				t.Fatalf("checkClientSocket(%04o gid=%d) error = %v", test.perm, test.gid, err)
			}
			if !test.accept && err == nil {
				t.Fatalf("checkClientSocket(%04o gid=%d) accepted the socket", test.perm, test.gid)
			}
		})
	}
}

func TestServerSocketAccessPolicyRequiresExactlyTheConfiguredAccess(t *testing.T) {
	group := uint32(4100)
	ownerOnly := newSocketAccessPolicy(nil)
	configured := newSocketAccessPolicy(&group)
	if ownerOnly.serverMode() != 0o600 || configured.serverMode() != 0o660 {
		t.Fatalf("server modes = %04o/%04o, want 0600/0660", ownerOnly.serverMode(), configured.serverMode())
	}
	if err := ownerOnly.checkServerSocket(socketIdentity{perm: 0o600, gid: 1}); err != nil {
		t.Fatalf("owner-only server socket: %v", err)
	}
	if err := ownerOnly.checkServerSocket(socketIdentity{perm: 0o660, gid: group}); err == nil {
		t.Fatal("owner-only server accepted a group-accessible socket")
	}
	if err := configured.checkServerSocket(socketIdentity{perm: 0o660, gid: group}); err != nil {
		t.Fatalf("group server socket: %v", err)
	}
	if err := configured.checkServerSocket(socketIdentity{perm: 0o660, gid: group + 1}); err == nil {
		t.Fatal("group server accepted a socket with another group")
	}
	if err := configured.checkServerSocket(socketIdentity{perm: 0o600, gid: group}); err == nil {
		t.Fatal("group server accepted a socket that was not opened to the group")
	}
	group = 1
	if configured.group != 4100 {
		t.Fatal("socket access policy aliases the caller's group value")
	}
}

func TestClientPinsSocketOwnerAndServerPeerCredential(t *testing.T) {
	serverUID := uint32(2000)
	identity := socketIdentity{device: 1, inode: 2, uid: serverUID, gid: 3000, perm: 0o660}
	otherUID := serverUID + 1
	// Without an expectation the owner must be this client or root.
	if err := checkSocketOwner(identity, nil, serverUID); err != nil {
		t.Fatalf("checkSocketOwner(no expectation, own socket) error = %v", err)
	}
	rootOwned := identity
	rootOwned.uid = 0
	if err := checkSocketOwner(rootOwned, nil, otherUID); err != nil {
		t.Fatalf("checkSocketOwner(no expectation, root socket) error = %v", err)
	}
	if err := checkSocketOwner(identity, nil, otherUID); err == nil {
		t.Fatal("checkSocketOwner(no expectation) accepted a socket owned by an unnamed UID")
	}
	if err := checkSocketOwner(identity, nil, 0); err == nil {
		t.Fatal("checkSocketOwner(no expectation) let a root client accept a socket owned by an unnamed UID")
	}
	if err := checkSocketOwner(identity, &serverUID, otherUID); err != nil {
		t.Fatalf("checkSocketOwner(expected owner) error = %v", err)
	}
	if err := checkSocketOwner(identity, &otherUID, serverUID); err == nil {
		t.Fatal("checkSocketOwner() accepted a socket owned by another UID")
	}

	if err := checkServerPeer(identity, identity, peerCredential{uid: serverUID}); err != nil {
		t.Fatalf("checkServerPeer(matching) error = %v", err)
	}
	for name, after := range map[string]socketIdentity{
		"replaced inode": {device: 1, inode: 9, uid: serverUID, gid: 3000, perm: 0o660},
		"changed group":  {device: 1, inode: 2, uid: serverUID, gid: 3001, perm: 0o660},
		"changed mode":   {device: 1, inode: 2, uid: serverUID, gid: 3000, perm: 0o600},
	} {
		if err := checkServerPeer(identity, after, peerCredential{uid: serverUID}); err == nil {
			t.Fatalf("checkServerPeer(%s) accepted a changed socket", name)
		}
	}
	if err := checkServerPeer(identity, identity, peerCredential{uid: otherUID, gid: 3000}); err == nil {
		t.Fatal("checkServerPeer() accepted a peer that is not the socket owner")
	}
}

func TestServerAdmitsOnlyAllowlistedPeerUIDs(t *testing.T) {
	allowed := map[uint32]struct{}{1001: {}}
	if !admitPeerCredential(allowed, peerCredential{pid: 10, uid: 1001, gid: 1001}) {
		t.Fatal("allowlisted peer UID was refused")
	}
	// A peer that can reach a group-accessible socket because it shares the
	// socket group is still refused unless its UID is allowlisted.
	if admitPeerCredential(allowed, peerCredential{pid: 11, uid: 1002, gid: 4100}) {
		t.Fatal("group member outside the UID allowlist was admitted")
	}
	if admitPeerCredential(map[uint32]struct{}{}, peerCredential{uid: 1001}) {
		t.Fatal("empty allowlist admitted a peer")
	}
}

func TestSocketDirectoryStaysPrivateToTheServer(t *testing.T) {
	const serverUID = uint32(2000)
	tests := []struct {
		name   string
		owner  uint32
		perm   os.FileMode
		accept bool
	}{
		{name: "owner only", owner: serverUID, perm: 0o700, accept: true},
		{name: "group searchable", owner: serverUID, perm: 0o750, accept: true},
		{name: "world searchable", owner: serverUID, perm: 0o755, accept: true},
		{name: "group writable", owner: serverUID, perm: 0o770},
		{name: "other writable", owner: serverUID, perm: 0o703},
		{name: "another owner", owner: serverUID + 1, perm: 0o700},
		{name: "root owner for a non-root server", owner: 0, perm: 0o755},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := checkSocketDirectory(test.owner, test.perm, serverUID)
			if test.accept && err != nil {
				t.Fatalf("checkSocketDirectory() error = %v", err)
			}
			if !test.accept && err == nil {
				t.Fatal("checkSocketDirectory() accepted the directory")
			}
		})
	}
}

// TestSameUIDGroupAccessibleSocketRoundTrip exercises the group option on a
// real socket without privileges: the server shares the socket with its own
// group, and only a client that expects that group and owner uses it.
func TestSameUIDGroupAccessibleSocketRoundTrip(t *testing.T) {
	group := uint32(os.Getegid())
	owner := uint32(os.Geteuid())
	server := startTestServer(t, ServerConfig{
		SocketPath:     testSocketPath(t),
		AllowedUIDs:    []uint32{uint32(os.Getuid())},
		SocketGroupGID: &group,
	})
	info, err := os.Lstat(server.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	if stat := info.Sys().(*syscall.Stat_t); info.Mode().Perm() != 0o660 || stat.Gid != group {
		t.Fatalf("socket mode/group = %04o/%d, want 0660/%d", info.Mode().Perm(), stat.Gid, group)
	}

	client, err := NewClient(ClientConfig{SocketPath: server.SocketPath(), ExpectedServerUID: &owner, SocketGroupGID: &group})
	if err != nil {
		t.Fatalf("NewClient(expected group and owner) error = %v", err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.GetCapabilities(ctx); err != nil {
		t.Fatalf("GetCapabilities() error = %v", err)
	}

	if _, err := NewClient(ClientConfig{SocketPath: server.SocketPath()}); err == nil {
		t.Fatal("NewClient() without an expected group accepted a group-accessible socket")
	}
	otherGroup := group + 1
	if _, err := NewClient(ClientConfig{SocketPath: server.SocketPath(), SocketGroupGID: &otherGroup}); err == nil {
		t.Fatal("NewClient() accepted a socket shared with an unexpected group")
	}
	otherOwner := owner + 1
	if _, err := NewClient(ClientConfig{SocketPath: server.SocketPath(), ExpectedServerUID: &otherOwner, SocketGroupGID: &group}); err == nil {
		t.Fatal("NewClient() accepted a socket owned by an unexpected UID")
	}
}

// TestSameUIDDefaultSocketStaysOwnerOnly pins the unchanged default: without a
// socket group the server creates a 0600 socket and a client with no new
// settings, or one pinning the expected owner, still connects.
func TestSameUIDDefaultSocketStaysOwnerOnly(t *testing.T) {
	server := startTestServer(t, ServerConfig{
		SocketPath:  testSocketPath(t),
		AllowedUIDs: []uint32{uint32(os.Getuid())},
	})
	info, err := os.Lstat(server.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("default socket mode = %04o, want 0600", info.Mode().Perm())
	}
	owner := uint32(os.Geteuid())
	for name, config := range map[string]ClientConfig{
		"default":        {SocketPath: server.SocketPath()},
		"expected owner": {SocketPath: server.SocketPath(), ExpectedServerUID: &owner},
	} {
		client, err := NewClient(config)
		if err != nil {
			t.Fatalf("NewClient(%s) error = %v", name, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		response, err := client.GetCapabilities(ctx)
		cancel()
		_ = client.Close()
		if err != nil || response.GetMeta().GetServerSequence() == 0 {
			t.Fatalf("GetCapabilities(%s) response/error = %v/%v", name, response, err)
		}
	}
}

func TestOptionalNumericIDAcceptsOnlyOneCanonicalID(t *testing.T) {
	var unset OptionalNumericID
	if unset.Value() != nil || unset.String() != "" {
		t.Fatalf("unset ID = %v/%q", unset.Value(), unset.String())
	}
	for _, raw := range []string{"0", "990", "4294967294"} {
		var id OptionalNumericID
		if err := id.Set(raw); err != nil || id.Value() == nil || id.String() != raw {
			t.Fatalf("Set(%q) value/string/error = %v/%q/%v", raw, id.Value(), id.String(), err)
		}
		first := id.Value()
		*first = 7
		if id.String() != raw {
			t.Fatal("Value() aliases the stored ID")
		}
		if err := id.Set("1"); err == nil {
			t.Fatal("Set() accepted a second value")
		}
	}
	for _, raw := range []string{"", "-1", "+1", "01", "0x10", "pi-platform", "4294967295", "4294967296", " 1"} {
		var id OptionalNumericID
		if err := id.Set(raw); err == nil {
			t.Fatalf("Set(%q) accepted a noncanonical or reserved ID", raw)
		}
	}
}

func TestListenServerRefusesTheNoIDSocketGroup(t *testing.T) {
	noID := uint32(math.MaxUint32)
	path := testSocketPath(t)
	server, err := ListenServer(ServerConfig{SocketPath: path, AllowedUIDs: []uint32{uint32(os.Getuid())}, SocketGroupGID: &noID})
	if err == nil {
		_ = server.Close()
		t.Fatal("ListenServer() accepted the kernel's no-ID group")
	}
	if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
		t.Fatalf("refused ListenServer() created the socket: %v", statErr)
	}
}

// TestListenServerRefusesPeerUIDsThatNameNoOnePrincipal: SO_PEERCRED reports
// 65534 for any peer whose UID is unmapped in the server's user namespace,
// and 4294967295 is the kernel's "no ID" value.
func TestListenServerRefusesPeerUIDsThatNameNoOnePrincipal(t *testing.T) {
	for _, config := range []ServerConfig{
		{AllowedUIDs: []uint32{uint32(os.Getuid()), 65534}},
		{AllowedUIDs: []uint32{math.MaxUint32}},
		{PeerUIDAuthorities: []PeerUIDAuthority{{UID: 65534, Peer: v1.ProtocolPeer_PROTOCOL_PEER_PLATFORMCTL}}},
		{PeerUIDAuthorities: []PeerUIDAuthority{{UID: math.MaxUint32, Peer: v1.ProtocolPeer_PROTOCOL_PEER_PLATFORMD}}},
	} {
		path := testSocketPath(t)
		config.SocketPath = path
		server, err := ListenServer(config)
		if err == nil {
			_ = server.Close()
			t.Fatalf("ListenServer(%+v) accepted a peer UID that names no one principal", config)
		}
		if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
			t.Fatalf("refused ListenServer() created the socket: %v", statErr)
		}
	}
}

func TestListenServerRefusesSocketGroupItCannotSet(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may give the socket any group")
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	member := map[uint32]bool{uint32(os.Getegid()): true}
	for _, gid := range groups {
		member[uint32(gid)] = true
	}
	foreign := uint32(4242424)
	for member[foreign] {
		foreign++
	}
	path := testSocketPath(t)
	server, err := ListenServer(ServerConfig{
		SocketPath:     path,
		AllowedUIDs:    []uint32{uint32(os.Getuid())},
		SocketGroupGID: &foreign,
		ServerPeer:     v1.ProtocolPeer_PROTOCOL_PEER_PLATFORMD,
	})
	if err == nil {
		_ = server.Close()
		t.Fatal("ListenServer() succeeded with a socket group the server cannot set")
	}
	if !errors.Is(err, ErrSocketGroup) {
		t.Fatalf("ListenServer() error = %v, want it classified as a socket group failure", err)
	}
	if _, statErr := os.Lstat(path); !os.IsNotExist(statErr) {
		t.Fatalf("failed ListenServer() left the socket behind: %v", statErr)
	}
}
