# Registered WASI tools

`wasi-tool` runs a registered WASI Preview 1 command on Linux with Wasmtime. A formatter, parser or converter receives its arguments and bytes, writes its result, and exits. Operators can run the tool directly or expose a particular registered name through the native sandbox's existing `sandboxd` command allowlist.

## Register and run a tool

Install Wasmtime and a reviewed binary WebAssembly core module on the execution host or in the execution image. The qualification uses Wasmtime 48.0.11. Keep the Wasmtime executable and the module at canonical absolute paths with regular files at their final components. Build the runner with `go build -o wasi-tool ./cmd/wasi-tool`. The running Linux kernel must support sealed executable memfds and `openat2` for workspace file access. [Wasmtime CLI](https://docs.wasmtime.dev/cli-options.html)

Supply the approved SHA-256 of each actual file in a JSON registry. This example registers one stdin filter and one file converter using the same module. Replace the angle-bracket values with the 64 lowercase hexadecimal digits from your reviewed artifacts.

```json
{
  "schemaVersion": 1,
  "wasmtime": {"path": "/opt/circulusd/bin/wasmtime", "digest": "sha256:<runtime hash>"},
  "tools": [
    {"name": "format", "module": {"path": "/opt/circulusd/modules/format.wasm", "digest": "sha256:<module hash>"}, "stdin": true},
    {"name": "convert", "module": {"path": "/opt/circulusd/modules/format.wasm", "digest": "sha256:<module hash>"}, "inputFile": "source.json", "outputFile": "result.json"}
  ]
}
```

The operator registry must be a single-link regular file owned by the invoking UID or by root, without group or other write access. Protect its containing directory from other writers. Run either command with an absolute registry path.

```sh
printf '%s\n' '{"value":42}' | ./wasi-tool -registry /opt/circulusd/wasi-tools.json format
./wasi-tool -registry /opt/circulusd/wasi-tools.json -workspace /srv/circulusd/projections/job42 convert
```

Each name starts with a lowercase ASCII letter and may contain lowercase letters, digits, hyphens and underscores, up to 63 characters. Arguments after the logical name belong to the module, including arguments starting with a dash. With `stdin: true`, close stdin after sending the input. Omit both `stdin` and `inputFile` for empty input. `inputFile` and `outputFile` grant access to those specific relative paths under the selected workspace. Parent directories must already exist. The runner rejects symlink traversal, mount crossings and hard-linked inputs. Output replaces the approved directory entry atomically with mode `0600` after a successful module exit. The guest receives no directory descriptors. With no `outputFile`, the caller receives the module's stdout.

## Expose one command to sandboxd

Package the registry at `/etc/circulusd/wasi-tools.json` as a root-owned file in the sealed execution image. Installed aliases require every directory from `/` through `/etc/circulusd` to be root-owned, free of symlinks, and protected against group and other writes. Install the runner and an executable link for each permitted module, for example `/usr/libexec/circulusd/wasi-command-format` pointing to `/usr/libexec/circulusd/wasi-tool`. Add only the per-tool link to the image's existing `sandboxd` command manifest.

```json
{"schemaVersion":1,"commands":[{"name":"format","path":"/usr/libexec/circulusd/wasi-command-format"}]}
```

`sandboxd` resolves `format` through its normal Spawn RPC. The `wasi-command-` entry selects the matching registry record, fixes the workspace to `/workspace`, and passes every argument through to the guest. The operator entry point `wasi-tool` accepts a registry path and belongs outside the command allowlist. The surrounding sandbox continues to enforce the process and workspace policies for the invocation. This tool can be packaged inside an execution backend without adding a session backend or changing the sandbox RPC protocol.

## Execution bounds and qualification

The runner verifies the runtime and module while copying them to sealed anonymous files. The guest receives no host environment variables, directory preopens or network access. A 30-second deadline covers preparation, guest execution and result delivery. Wasmtime is killed on timeout or cancellation. Host file copies check cancellation between chunks and before publishing output. A filesystem syscall already waiting on a stalled mount must return before the runner can continue or exit. The atomic rename commits a successful file result. Each guest has 100 million execution fuel and 100 million host-call fuel, a 64 MiB linear memory maximum, one memory, one instance and at most 10,000 table elements. Stdin or the selected input file is limited to 8 MiB, and stdout plus stderr share an 8 MiB limit. The linear memory limit applies to the guest. The outer sandbox or host service supplies host process memory and concurrency limits. Filesystem outputs require a writable, invocation-owned projection. Existing workspace lease and commit rules apply when the runner executes under `sandboxd`.

A module's nonzero exit status passes through. Capture overflow, a deadline, invalid registration or a failed artifact check returns status 125. These outcomes discard file output. Run the qualification with an installed Wasmtime executable. It compiles the included Go fixture for `GOOS=wasip1 GOARCH=wasm` and exercises stdin, workspace conversion, failure handling and execution limits.

```sh
CIRCULUSD_TEST_WASMTIME=/opt/circulusd/bin/wasmtime go test -count=1 ./internal/wasitool
```
