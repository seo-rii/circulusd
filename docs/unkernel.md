# Running ARM64 tools with unkernel

The `unkernel` execution provider boots an ARM64 Linux userspace inside a WebAssembly Linux kernel. Each guest has its own Node process on a Linux executord host. It uses the same logical command manifest, authenticated sandboxd protocol and materialized workspace format as the other platform backends. The guest has one vCPU and external networking is disabled. Host CPU and RSS budgets belong on the service that owns the Node processes. A policy that requires hardware microVM isolation selects Firecracker.

## Select and provision the backend

Enable `executors.unkernel`, include `unkernel` in `execution.allowedBackends` and select it with the trusted session policy. The dedicated `unkernel` install profile uses it as the only enabled executor and the default backend. Signed extensions must allow it. The environment revision needs architecture `aarch64`, its existing `sandboxdDigest`, and `artifacts.unkernel` with `kernelDigest`, `rootfsDigest` and `commandManifestDigest`. The resolver includes these pins in the environment revision digest. The SDK version is pinned in the workspace lockfile. Supply local artifacts on an offline host.

```yaml
executors:
  unkernel:
    enabled: true
    nodeBinary: /usr/bin/node
    launcherPath: /opt/circulusd/packages/unkernel-runtime/launch.mjs
    runtimeDirectory: /run/circulusd/unkernel
    kernelPath: /opt/circulusd/guests/unkernel.wasm
    rootfsPath: /opt/circulusd/guests/alpine.erofs
    sandboxdPath: /opt/circulusd/guests/sandboxd-arm64
    commandManifestPath: /opt/circulusd/guests/commands.json
    memoryMiB: 256
    maxSandboxes: 4
```

Install the pinned Node dependencies alongside the launcher with `pnpm install --frozen-lockfile`. Use the paired kernel from the SDK's `dist/unkernel.wasm` and an EROFS distro from its matching upstream release. Cross-compile the guest supervisor with `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o sandboxd-arm64 ./cmd/sandboxd`. Provision the runtime directory as mode 0700 owned by the daemon. Keep the Node executable, launcher and dependencies under administrator control. The launcher checks the four guest artifact digests before boot.

The Go provider leases a sandboxd client after the nonce handshake with the exact guest and generation. Guest commands run as UID/GID 1000 with no supplementary groups and `no_new_privs`; the root-owned control socket belongs to the guest relay. The workspace travels as a bounded archive into a private guest filesystem. Finalization freezes the guest projection and returns a new manifest for the Workspace owner to commit under its protection permit. The workspace never mounts a host directory in the guest.

The profile admits up to four guests by default and accepts `maxSandboxes` from 1 to 64. Each guest uses 128 to 512 MiB of guest RAM. The materialized workspace transfer is limited to 64 MiB of raw tar each way and 16,384 entries. Read-only projections are bind-mounted read-only. Each guest tool runs in a cgroup in the guest, and finalization terminates the tool cgroup before exporting. Discard partial output on an export error.

The provider retains generation fences for up to 4,096 distinct session cache keys during its lifetime. Once that table is full, admission for new keys fails even after their predecessors have been destroyed. Replacing the provider requires quiescing its guests and revalidating sessions against the durable authority.

## Compose session execution

Construct one `executiondispatch.Runtime` per approved execution profile with `NewRuntime`. Supply the parsed platform configuration, independent resource, network and effective policy pins, and a signed session plan. Reuse this runtime across sessions so its generation fences and guest capacity limit cover all its callers. `OpenSession` checks each plan against the approved profile. `Materialize` binds the initial Workspace projection to a guest.

The broker routes `executor.run` through `NewStarter` with that guest, a verified native effect ledger and a verified Workspace authority. The authority must resolve the command and the Workspace-issued protection permit for the exact dispatch, and durably publish the result under the same fence. The starter checks the command digest before sending it to sandboxd. The underlying sandboxd RPC also supports streaming stdin, signals and cancellation. The Session dispatch adapter currently accepts commands with closed stdin. The guest enforces the Workspace permit expiry for both queued starts and running tools. The dispatch deadline further limits when a process may start.

## Verify a host

`go run ./cmd/unkernel-qualify /absolute/path/probe.json` creates disposable read-write and read-only guests, runs a fixed shell command through authenticated sandboxd, verifies credentials, stdio, exit status and workspace readback, then destroys the guest. For this fixture supply a sealed manifest with a logical command named `sh` pointing to `/bin/sh`. No model credentials or network access are needed. The probe JSON must be a regular file owned by the current user with mode 0600.

For a source checkout with Go modules and Node dependencies installed, `python3 scripts/tests/qualify_unkernel.py /path/to/alpine.erofs` builds the guest, creates a private fixture profile, runs the same check and cleans up. The script verifies the SHA-256 of the Alpine image from upstream release `v0.3.0-261202-b033dc7`.

The JSON takes the seven paths above in lower camel case, using `runDir` for the runtime directory, plus `memoryMiB`. Supply `kernelDigest`, `rootfsDigest`, `sandboxdDigest`, `commandManifestDigest`, `environmentDigest`, `resourceDigest`, `networkDigest` and `effectivePolicyDigest` as canonical `sha256:<64 lowercase hex>` strings from the trusted fixture. For an install report, pass the same JSON with `platformctl doctor --profile unkernel --unkernel-profile /absolute/path/probe.json`. The doctor verifies the paths and guest memory setting against the platform YAML. Without an explicit live probe, the gate reports `NOT_RUN`.

The default executord control socket still serves diagnostics. The provider and session dispatch adapter are for a workload composition with a durable Session start claim and a Workspace authority. The current standalone platformd also requires its separate production dependency graph before it will admit public sessions.
