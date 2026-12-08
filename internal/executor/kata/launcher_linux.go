//go:build linux

package kata

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sandboxrpc"
	"github.com/hancomac/circulusd/internal/strictjson"
)

// Request is furnished by the trusted executor. Its client retains the same
// 32-byte nonce for the existing authenticated sandboxrpc handshake.
type Request struct {
	SandboxID  string
	Generation uint64
	SocketPath string
	Nonce      []byte
}

type cluster struct{ p Profile }

func (c cluster) cmd(ctx context.Context, args ...string) *exec.Cmd {
	global := []string{"--kubeconfig=" + c.p.Kubeconfig, "--context=" + c.p.Context, "--namespace=" + c.p.Namespace}
	cmd := exec.CommandContext(ctx, c.p.Kubectl, append(global, args...)...)
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

type limitedOutput struct {
	buf bytes.Buffer
	max int
}

func (b *limitedOutput) Write(data []byte) (int, error) {
	if len(data) > b.max-b.buf.Len() {
		return 0, errors.New("kata: kubectl response exceeds limit")
	}
	return b.buf.Write(data)
}
func (c cluster) run(ctx context.Context, stdin []byte, args ...string) (object, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := c.cmd(ctx, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	out := &limitedOutput{max: 1 << 20}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("kata: kubectl %s: %w", args[0], err)
	}
	if out.buf.Len() == 0 {
		return nil, nil
	}
	var result object
	err := json.Unmarshal(out.buf.Bytes(), &result)
	return result, err
}
func (c cluster) verifyClass(ctx context.Context) error {
	data, err := c.run(ctx, nil, "get", "runtimeclass.node.k8s.io", c.p.RuntimeClass, "-o", "json")
	if err != nil {
		return err
	}
	meta, _ := data["metadata"].(object)
	if meta["uid"] != c.p.RuntimeClassUID || meta["name"] != c.p.RuntimeClass || data["handler"] != c.p.Handler || meta["deletionTimestamp"] != nil {
		return errors.New("kata: RuntimeClass identity or CRI handler mismatch")
	}
	return nil
}
func (c cluster) verifyNetwork(ctx context.Context) error {
	list, err := c.run(ctx, nil, "get", "networkpolicies.networking.k8s.io", "-o", "json")
	if err != nil {
		return err
	}
	items, _ := list["items"].([]any)
	denied := false
	for _, it := range items {
		p, _ := it.(object)
		spec, _ := p["spec"].(object)
		for _, dir := range []string{"ingress", "egress"} {
			if rules, _ := spec[dir].([]any); len(rules) > 0 {
				return errors.New("kata: namespace contains an additive network allow rule")
			}
		}
		meta, _ := p["metadata"].(object)
		if meta["deletionTimestamp"] != nil {
			continue
		}
		selector, ok := spec["podSelector"].(object)
		types, _ := spec["policyTypes"].([]any)
		in, out := false, false
		for _, v := range types {
			in = in || v == "Ingress"
			out = out || v == "Egress"
		}
		denied = denied || (ok && len(selector) == 0 && in && out)
	}
	if !denied {
		return errors.New("kata: namespace requires a deny-all ingress and egress NetworkPolicy")
	}
	return nil
}
func (c cluster) verifyWorkspace(ctx context.Context) error {
	if c.p.WorkspaceClaim == "" {
		return nil
	}
	v, err := c.run(ctx, nil, "get", "persistentvolumeclaim", c.p.WorkspaceClaim, "-o", "json")
	if err != nil {
		return err
	}
	meta, _ := v["metadata"].(object)
	labels, _ := meta["labels"].(object)
	spec, _ := v["spec"].(object)
	status, _ := v["status"].(object)
	if meta["uid"] != c.p.WorkspaceClaimUID || meta["deletionTimestamp"] != nil || labels["circulusd.io/workspace"] != c.p.WorkspaceID || status["phase"] != "Bound" || spec["volumeMode"] != "Filesystem" {
		return errors.New("kata: workspace PVC identity, type or phase mismatch")
	}
	annotations, _ := meta["annotations"].(object)
	encoded, _ := annotations["circulusd.io/workspace-binding"].(string)
	var actual sandboxrpc.WorkspaceScope
	if annotations["circulusd.io/workspace-protection-expires-at-unix-ms"] != strconv.FormatInt(c.p.ProtectionExpiresAtUnixMS, 10) ||
		len(encoded) == 0 || len(encoded) > 16<<10 || strictjson.Decode([]byte(encoded), &actual) != nil || actual != c.p.Binding {
		return errors.New("kata: PVC binding differs from the authorized projection")
	}
	modes, _ := spec["accessModes"].([]any)
	if !c.p.ReadOnly && (len(modes) != 1 || modes[0] != "ReadWriteOncePod") {
		return errors.New("kata: writable projection requires ReadWriteOncePod")
	}
	return nil
}

func asJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func (c cluster) get(ctx context.Context, name string) (object, error) {
	return c.run(ctx, nil, "get", "pod", name, "--ignore-not-found=true", "-o", "json")
}

func (c cluster) remove(ctx context.Context, name, owner, knownUID string) error {
	data, err := c.get(ctx, name)
	if err != nil {
		return err
	}
	if data == nil {
		return nil
	}
	meta, _ := data["metadata"].(object)
	labels, _ := meta["labels"].(object)
	id, _ := meta["uid"].(string)
	if labels["circulusd.io/launch"] != owner || !uid.MatchString(id) || (knownUID != "" && id != knownUID) {
		return errors.New("kata: refusing cleanup of a different Pod")
	}
	options := object{"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": object{"uid": id}}
	if _, err := c.run(ctx, asJSON(options), "delete", "--raw=/api/v1/namespaces/"+c.p.Namespace+"/pods/"+name, "-f", "-"); err != nil {
		return err
	}
	tick := time.NewTicker(300 * time.Millisecond)
	defer tick.Stop()
	for {
		current, err := c.get(ctx, name)
		if err != nil {
			return err
		}
		m, _ := current["metadata"].(object)
		if current == nil || m["uid"] != id {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func (c cluster) awaitGuest(ctx context.Context, name, id string, expected object) error {
	tick := time.NewTicker(300 * time.Millisecond)
	defer tick.Stop()
	for {
		data, err := c.get(ctx, name)
		if err != nil {
			return err
		}
		m, _ := data["metadata"].(object)
		if m["uid"] != id {
			return errors.New("kata: Pod generation changed before launch")
		}
		if err := verifyPod(data, expected); err != nil {
			return err
		}
		status, _ := data["status"].(object)
		switch status["phase"] {
		case "Failed", "Succeeded":
			return errors.New("kata: Pod terminated before launch")
		case "Running":
			spec, _ := data["spec"].(object)
			node, _ := spec["nodeName"].(string)
			if node == "" || strings.HasPrefix(node, "-") {
				return errors.New("kata: missing assigned node")
			}
			nodeData, err := c.run(ctx, nil, "get", "node", node, "-o", "json")
			if err != nil {
				return err
			}
			meta, _ := nodeData["metadata"].(object)
			labels, _ := meta["labels"].(object)
			if labels[nodeLabel] != c.p.NodePool || (c.p.NodeArchitecture != "" && labels["kubernetes.io/arch"] != c.p.NodeArchitecture) {
				return errors.New("kata: assigned node is outside the verified pool")
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func (c cluster) remote(ctx context.Context, name, id, script string) *exec.Cmd {
	return c.cmd(ctx, "exec", "-i", "pod/"+name, "-c", containerName, "--", "/bin/sh", "-ec", script, "kata", id)
}

func (c cluster) connect(ctx context.Context, name, id string, socket net.Conn) {
	defer socket.Close()
	cmd := c.remote(ctx, name, id, relay)
	input, err := cmd.StdinPipe()
	if err != nil {
		return
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		return
	}
	if err = cmd.Start(); err != nil {
		input.Close()
		output.Close()
		return
	}
	cancelIO := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer cancelIO()
	go func() { _, _ = io.Copy(input, socket); input.Close() }()
	_, _ = io.Copy(socket, output)
	socket.Close()
	_ = cmd.Wait()
}

func validateRequest(r Request) error {
	if _, err := identity.Parse(identity.Sandbox, r.SandboxID); err != nil || r.Generation < 1 || r.Generation > 1<<53-1 || len(r.Nonce) != 32 {
		return errors.New("kata: invalid sandbox launch identity or nonce")
	}
	if !filepath.IsAbs(r.SocketPath) || filepath.Clean(r.SocketPath) != r.SocketPath || len(r.SocketPath) > 107 {
		return errors.New("kata: invalid private socket path")
	}
	dir, err := os.Lstat(filepath.Dir(r.SocketPath))
	if err != nil {
		return err
	}
	if !dir.IsDir() || dir.Mode().Perm() != 0700 || int(dir.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("kata: socket directory must be private and owned by the executor")
	}
	return nil
}

// Run owns a single Pod until cancellation, guest exit or its fixed lifetime.
// Ready is called only after admission validation and guest sandboxd startup.
// The ready callback's RPC client independently authenticates sandboxd.
func Run(ctx context.Context, p Profile, r Request, ready func()) (returnErr error) {
	if ctx == nil {
		return errors.New("kata: nil launch context")
	}
	if err := p.Validate(); err != nil {
		return err
	}
	if err := validateRequest(r); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: r.SocketPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chmod(r.SocketPath, 0600); err != nil {
		return err
	}
	c := cluster{p}
	protectionEnd := time.UnixMilli(p.ProtectionExpiresAtUnixMS)
	durationEnd := time.Now().Add(time.Duration(p.MaxSeconds) * time.Second)
	if durationEnd.Before(protectionEnd) {
		protectionEnd = durationEnd
	}
	ctx, cancel := context.WithDeadline(ctx, protectionEnd)
	defer cancel()
	if err = c.verifyWorkspace(ctx); err != nil {
		return err
	}
	if err = c.verifyClass(ctx); err != nil {
		return err
	}
	if err = c.verifyNetwork(ctx); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	remaining := time.Until(deadline) / time.Second
	if remaining < 1 {
		return errors.New("kata: workspace protection does not cover a full second of Pod lifetime")
	}
	p.MaxSeconds = uint32(remaining)
	guestGrant := GuestWorkspaceGrant{Scope: p.Binding, DeadlineUnixMS: deadline.UnixMilli()}
	var token [16]byte
	rand.Read(token[:])
	owner := hex.EncodeToString(token[:])
	name := "circulusd-kata-" + owner
	raw := asJSON(pod(p, r, name, owner))
	var expected object
	if err = json.Unmarshal(raw, &expected); err != nil {
		return err
	}
	var id string
	defer func() {
		cleanup, finish := context.WithTimeout(context.Background(), 45*time.Second)
		defer finish()
		if err := c.remove(cleanup, name, owner, id); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("kata: cleanup of %s/%s: %w", p.Namespace, name, err))
		}
	}()
	admitted, err := c.run(ctx, raw, "create", "-f", "-", "-o", "json")
	if err != nil {
		return err
	}
	meta, _ := admitted["metadata"].(object)
	id, _ = meta["uid"].(string)
	if !uid.MatchString(id) {
		return errors.New("kata: admitted Pod has no UID")
	}
	if err = verifyPod(admitted, expected); err != nil {
		return err
	}
	startup, stopStartup := context.WithTimeout(ctx, 120*time.Second)
	defer stopStartup()
	if err = c.awaitGuest(startup, name, id, expected); err != nil {
		return err
	}
	if err = c.verifyWorkspace(startup); err != nil {
		return err
	}
	if err = c.verifyClass(startup); err != nil {
		return err
	}
	if err = c.verifyNetwork(startup); err != nil {
		return err
	}
	binding := c.remote(startup, name, id, provisionWorkspaceBinding)
	binding.Stdin = bytes.NewReader(asJSON(guestGrant))
	if err = binding.Run(); err != nil {
		return fmt.Errorf("kata: provision immutable workspace binding: %w", err)
	}
	init := c.remote(startup, name, id, initialize)
	init.Stdin = bytes.NewReader(r.Nonce)
	if err = init.Run(); err != nil {
		return fmt.Errorf("kata: bootstrap sandboxd: %w", err)
	}
	stopStartup()
	serve, cancelServe := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancelServe(); listener.Close(); wg.Wait() }()
	end := context.AfterFunc(serve, func() { listener.Close() })
	defer end()
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-serve.Done():
				return
			case <-tick.C:
				v, e := c.get(serve, name)
				m, _ := v["metadata"].(object)
				s, _ := v["status"].(object)
				if e != nil || m["uid"] != id || m["deletionTimestamp"] != nil || s["phase"] != "Running" {
					cancelServe()
					return
				}
			}
		}
	}()
	acceptDone := make(chan error, 1)
	wg.Add(1)
	go func() { defer wg.Done(); acceptDone <- c.accept(serve, listener, name, id, &wg) }()

	if ready != nil {
		ready()
	}
	err = <-acceptDone
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if serve.Err() != nil {
		return errors.New("kata: Pod stopped or cluster status unavailable")
	}
	return err
}

func (c cluster) accept(ctx context.Context, listener *net.UnixListener, name, id string, wg *sync.WaitGroup) error {
	slots := make(chan struct{}, 16)
	for {
		socket, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("kata: Pod or relay unavailable: %w", err)
		}
		select {
		case slots <- struct{}{}:
			wg.Add(1)
			go func() { defer wg.Done(); defer func() { <-slots }(); c.connect(ctx, name, id, socket) }()
		default:
			socket.Close()
		}
	}
}
