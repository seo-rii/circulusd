# gVisor native execution

A Linux `sandboxd` launched with `--backend gvisor` starts each approved tool invocation in a fresh rootless `runsc` sandbox. The existing private Unix socket carries the launch nonce, dispatch and workspace permits, process I/O, signals, and exit status. The handshake reports `gvisor-sandbox` containment. The Sentry uses the systrap platform on native amd64 or arm64 Linux. Policies requiring a hardware microVM still require Firecracker.

## Prepare an offline environment

Install the approved upstream runsc release and any sibling executables under `gvisor-bin/` on the worker. The installation digest covers the relative name and content of each runtime executable. Prepare an uncompressed native rootfs tar containing real directories and regular files, with parent directories before their children. Include `dev/`, `proc/`, `tmp/`, `workspace/`, the approved tools, and their runtime dependencies. The tar reader rejects links, devices, duplicate paths and entries outside the image. Root and service-owned inputs and parent directories must be protected against group and world writes. [gVisor installation](https://gvisor.dev/docs/user_guide/install/) · [Rootless execution](https://gvisor.dev/docs/user_guide/rootless/)

The ordinary sealed command manifest uses immutable guest paths. For example, a qualification image containing static BusyBox can use the following manifest.

```json
{"schemaVersion":1,"commands":[{"name":"tool","path":"/bin/busybox"}]}
```

Measure the installation under the non-root service account that owns the command manifest. The command emits a candidate execution environment revision to stdout. Catalog approval and selection determine the digest accepted at launch.

```sh
go build -o ./sandboxd ./cmd/sandboxd
go run ./cmd/gvisor-pins \
  --runsc /opt/gvisor/bin/runsc \
  --rootfs-tar /opt/circulusd/env/rootfs.tar \
  --sandboxd ./sandboxd \
  --command-manifest /etc/circulusd/commands.json \
  --environment-id env_AAAAAAAAAAAAAAAAAAAAAAAAAA
```

The revision pins the runsc installation, rootfs bytes, logical command allowlist, supervisor binary, and the supported gVisor seccomp and filesystem policies. Its architecture must match the worker. The runtime verifies its own executable and the approved revision, stages private copies of runsc and the guest image, and checks that each approved executable exists in the immutable image before accepting the launch nonce.

## Launch a bound workspace

Enable `executors.gvisor.enabled` and include `gvisor` in `execution.allowedBackends`. The dedicated `gvisor` install profile requires it as the only enabled and default executor. Trusted session composition selects `sessionplan.Policy.Backend = executor.BackendGVisor` and supplies the matching capability. The extension revision, security assessment, environment revision, and host policy must allow that selection.

The launch profile supports up to 32 KiB of JSON. The trusted launcher materializes the approved workspace into a private directory, holds its protection for the lifetime of the sandbox generation, and writes a service-owned mode-0600 JSON profile. Populate these fields from the verified session and projection.

| Field | Value |
| --- | --- |
| `sandboxId`, `generation` | The new sandbox handle and generation |
| `runscPath`, `rootfsTar` | Canonical absolute paths to the approved local assets |
| `runtimeDirectory` | Private service-owned staging directory outside the workspace |
| `workspace`, `workspaceDigest` | Private materialized workspace path and its authorized canonical manifest root |
| `workspaceLimits` | `MaxEntries`, `MaxFileBytes`, and `MaxTotalBytes` from trusted workspace policy |
| `revision` | The complete environment revision approved by the plan, in the JSON representation emitted by `gvisor-pins` |
| `maximumProcesses` | Concurrent runsc sandboxes allowed for this supervisor, from 1 to 64 |
| `binding` | `tenantId`, `userId`, `sessionId`, `workspaceId`, `access`, `pinnedRevision`, `projectionGeneration`, `authorizationGeneration`, `leaseId`, and `leaseGeneration` |

`access` accepts `read-only` and `read-write`. A write projection requires the active lease ID and generation. A read-only projection uses an empty lease ID and zero lease generation. Before serving, sandboxd scans the directory using the workspace limits and compares the manifest root to `workspaceDigest`. A new workspace binding requires a new launch. Keep the workspace exclusive to its projection and use a local dedicated filesystem or quota for writes.

Start sandboxd with the service's pre-opened launch-nonce pipe on FD 3. Pass the environment digest obtained independently from the admitted plan. The manifest, launch profile and control socket must reside outside the workspace.

```sh
./sandboxd --backend gvisor --gvisor-profile "$profile" \
  --sandbox-id "$sandbox_id" --generation "$generation" \
  --execution-environment-digest "$environment_digest" --protocol-version 1 \
  --command-manifest "$manifest" --command-manifest-owner-uid "$manifest_uid" \
  --control-socket "$socket" --allow-client-uid "$executor_uid" 3<&"$nonce_fd"
```

Every Spawn must match the launch-time workspace identity, access, revision, generations and lease. Execution ends at the earlier of the tool timeout and the permit deadline. The supervisor captures stdout and stderr and emits the guest exit status. Cancel signals all processes in the invocation's runsc container. An unsuccessful force-delete quarantines the runtime and preserves its private state for recovery.

## Host boundary

The guest has a read-only image, an ephemeral 16 MiB `/tmp`, and a single `/workspace` bind mount with the approved access. A rootless user namespace maps guest UID 0 to the non-root host service account. The OCI process has empty capability sets and `noNewPrivileges`. Direct filesystem access, host Unix sockets, host FIFOs, and external networking are disabled. The guest retains its own loopback interface. [gVisor filesystem](https://gvisor.dev/docs/user_guide/filesystem/) · [gVisor networking](https://gvisor.dev/docs/user_guide/networking/)

The daemon enforces per-invocation rlimits and its local concurrency bound. The service supervisor must provision aggregate CPU, memory, PID and storage limits and reap the entire service cgroup on failure. The trusted launcher owns broker admission, lease revocation and fencing, private directory lifetime, and durable workspace publication after a final manifest scan. The executord diagnostic socket continues to report `NOT_RUN` absent operator qualification. This backend targets native tools. Workerd outer isolation has its own policy.

## Qualify the real runtime

Supply an offline rootfs with a static native `/bin/busybox` to the opt-in Linux tests. Assets stay local and the tests create short-lived private state directories. The tests exercise the standard sandboxd launch and authenticated socket, reject a stale projection, observe a guest exit code and workspace write, check read-only mounts and isolated host paths, exercise streamed I/O, and cancel a process with a detached descendant.

```sh
CIRCULUSD_GVISOR_RUNSC=/opt/gvisor/bin/runsc \
CIRCULUSD_GVISOR_ROOTFS=/opt/circulusd/env/smoke-rootfs.tar \
go test -p 1 ./cmd/sandboxd ./internal/executor/gvisor -run TestLive -count=1 -v
```
