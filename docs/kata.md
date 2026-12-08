# Running sandboxd with Kata Containers

`kata-launch` creates one Kubernetes Pod for a broker-issued sandbox generation. A trusted executor starts the launcher with a private profile, passes its 32-byte launch nonce through file descriptor 3, then uses the existing sandboxd RPC client on the local Unix socket. The Pod lives until cancellation, failure or its configured maximum lifetime. No Kubernetes listener or public TCP service is needed.

## Provision the execution environment

- Install Kata Containers on the worker nodes and configure the CRI runtime handler to use the intended hypervisor and guest kernel. Create a Kubernetes RuntimeClass for that handler. The launcher compares its name, UID and handler before releasing the nonce. Maintain the host runtime configuration and protect the `circulusd.node-restriction.kubernetes.io/kata-pool` node label using the Node authorizer and NodeRestriction admission plugin. A RuntimeClass name alone cannot attest what a node actually runs. Existing policies requiring the qualified Firecracker boundary continue to select Firecracker. [Kubernetes RuntimeClass](https://kubernetes.io/docs/concepts/containers/runtime-class/) · [Protected node labels](https://kubernetes.io/docs/concepts/scheduling-eviction/assign-pod-node/#node-isolation-restriction)
- Use a dedicated namespace under operator control. Lock down creation and updates of RuntimeClasses, node labels, NetworkPolicies, Pods and PVCs. Only the trusted executor and administrators may exec into these Pods. Install a CNI that enforces both ingress and egress NetworkPolicy. The launcher requires a namespace-wide deny-all ingress and egress policy and rejects additional allow rules. Keep that invariant in admission policy throughout each Pod lifetime. Kubernetes NetworkPolicy retains implementation-specific behavior including special treatment of node traffic. [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- Preload an offline digest-pinned Linux OCI image on each approved node. The Pod uses imagePullPolicy Never and requires an image containing this version of `/usr/local/bin/sandboxd`, `/bin/sh`, `mkdir`, `mkfifo`, `stat`, `chmod`, `cat`, `rm`, `sleep`, `/usr/bin/socat`, `/usr/bin/setpriv` and the logical command manifest at `/etc/circulusd/commands.json`. Give the manifest UID 1001, GID 0 and mode 0440 so the root-group supervisor can read it. Keep its parent directories traversable by the supervisor. Provision immutable/bounded commands in the image for guest UID/GID 1000.
- The supervisor runs as UID 0 inside the Kata guest, with a read-only root filesystem, `allowPrivilegeEscalation: false`, RuntimeDefault seccomp and only SETUID, SETGID and KILL. Every accepted command goes through `setpriv` and executes as UID/GID 1000 with supplementary groups cleared and no new privileges. Before reading the nonce, the supervisor requires its control-volume root to be owned by UID 0 and sets it to mode 0700. Do not allow admission to inject sidecars, host volumes or tokens. Configure namespace quotas for VM count and volume usage, and node-level Pod PID limits. The profile specifies 1 CPU, 512 MiB memory and 64 MiB ephemeral storage per Pod before any RuntimeClass overhead.
- The executord cluster identity needs read access to the named RuntimeClass, assigned Nodes, namespace NetworkPolicies and approved PVCs. It needs `get/create/delete` on Pods and `create` on `pods/exec` in the dedicated namespace. Namespace RBAC and admission policy must restrict these powerful permissions to the intended Pods and images. The launcher does not mount cluster credentials or a service-account token inside a Pod.

## Run a sandbox generation

Build `go build ./cmd/kata-launch` on the trusted Linux launcher host and `go build ./cmd/sandboxd` for the image architecture. Provide an absolute path to a compatible `kubectl`, an explicit kubeconfig and context. Store the launch profile as a private file owned by the launcher account. This example describes an empty, disposable workspace. Replace each digest and identifier with its provisioned value.

```json
{
  "kubectl": "/usr/bin/kubectl",
  "kubeconfig": "/etc/circulusd/kata/kubeconfig",
  "context": "execution-cluster",
  "namespace": "circulusd-kata",
  "runtimeClass": "circulusd-kata",
  "runtimeClassUid": "<runtimeclass-uid>",
  "handler": "kata-qemu",
  "nodePool": "approved",
  "nodeArchitecture": "amd64",
  "image": "registry.internal/circulusd/sandbox@sha256:<64-lowercase-hex>",
  "environmentDigest": "sha256:<64-lowercase-hex>",
  "resourceDigest": "sha256:<64-lowercase-hex>",
  "networkDigest": "sha256:<64-lowercase-hex>",
  "effectivePolicyDigest": "sha256:<64-lowercase-hex>",
  "maxSeconds": 300,
  "readOnly": false
}
```

The executor creates an owned mode-0700 socket directory. It retains its copy of the nonce, writes exactly 32 bytes to the launcher's descriptor-3 pipe and closes the write end. No nonce is placed in a Kubernetes object, command argument or environment variable.

```sh
kata-launch --profile /etc/circulusd/kata/private-profile.json \
  --sandbox-id "$SANDBOX_ID" --generation "$GENERATION" \
  --control-socket "$PRIVATE_RUN_DIR/control.sock" 3<&"$NONCE_PIPE_FD"
```

Alternatively, pass `--config /etc/circulusd/platform.yaml` and enable `executors.kata.enabled`, set `executors.kata.profilePath`, and include `kata` in `execution.allowedBackends`. A dedicated `kata` installation sets the default backend to `kata`. The standalone platformd production session graph still requires its own workload composition. In-process executors can call `kata.RunPlan` with a compiled session plan to check the signed OCI image and environment, workspace identity, access mode and policy digests before launch.

After `READY`, use `sandboxrpc.NewClient` with the local socket, the launcher user's UID and the same sandbox ID, generation and nonce. `Ready` authenticates the guest. `Spawn` uses the normal broker dispatch and Workspace protection permits, backend `KATA` and the pinned environment digest. `WriteStdin`, `CloseStdin`, `Attach`, `Wait` and `Cancel` use the existing sandboxd protocol. Up to 16 concurrent relay connections are accepted. Per-process cancellation signals the command's process group. A detached descendant can survive until the Pod terminates. Destroy the generation before accepting a workspace commit or releasing its lease.

## Workspace and teardown

An empty workspace is a per-Pod 64 MiB memory-backed emptyDir. To use a materialized workspace, the Workspace controller first acquires its lease and prepares a bound filesystem PVC in the dedicated namespace. Set `workspaceClaim`, `workspaceClaimUid` and `workspaceId` in the private profile. Set the PVC label `circulusd.io/workspace` to the same canonical workspace ID. Writable PVCs require ReadWriteOncePod. The launcher verifies the claim before creation and again before delivering the nonce, and requests a read-only mount when configured. Maintain the PVC identity and lease throughout the session. [Kubernetes volume access modes](https://kubernetes.io/docs/concepts/storage/persistent-volumes/#access-modes)

Stop the launcher and wait for successful Pod teardown before scanning or committing a writable PVC. Cleanup verifies the random launch ownership label and deletes with a Pod UID precondition. The launcher never deletes the PVC. On an ambiguous API error, including cleanup failure, keep the workspace fenced until the owning operator verifies termination. If the launcher is killed abruptly, Pod activeDeadlineSeconds bounds a scheduled VM's lifetime. Configure namespace cleanup for abandoned Pending or terminal Pods. The launcher's local integration test exercises a simulated Kubernetes API and an authenticated sandboxd connection. A real host acceptance run must verify that the configured runtime actually boots a VM, UID 1000 cannot modify or rename the control directory, the CNI denies unwanted traffic, resource limits hold, and stopping the generation releases its workspace.

## Live guest qualification

Prepare a private test profile with `readOnly: true`, an emptyDir workspace and the approved `sh` command mapped to the image's POSIX shell. The shell needs the `id` utility. Run the following command on the executor host with access to the dedicated test namespace. It creates one Pod, authenticates sandboxd, exercises a manifest command, checks the guest's UID/GID, protected control directory, read-only workspace, stdout, stderr and exit status, and waits for UID-conditional Pod deletion.

```sh
CIRCULUSD_KATA_TEST_PROFILE=/absolute/path/to/qualification.json \
  go test -count=1 -tags kata_live -run '^TestLiveKata$' -v ./internal/executor/kata
```
