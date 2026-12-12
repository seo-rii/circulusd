# api

The versioned `v1alpha` wire contract: protobuf services and messages, the
generated Go code, the checked-in descriptor set, and the JSON Schemas for
machine-readable documents.

## Run a turn over HTTP

Start the local harness using the [quick start](../README.md#quick-start).
The examples below use its in-memory HTTP API on port 8090, with `curl`
and `jq` in a second terminal. The `platformd-dev` daemon on port 8081
serves diagnostics.

Check the model and available tools, then create a session. A successful
creation returns HTTP 201 and a new `sessionId`.

```sh
base=http://127.0.0.1:8090/v1
curl -fsS "$base/capabilities" | jq '{model: .model.kind, tools: [.tools[].name]}'
session_id=$(curl -fsS -H 'Content-Type: application/json' -d '{}' "$base/sessions" | jq -er '.sessionId')
```

Submit a calculator request to that session.

```sh
curl -fsS -H 'Content-Type: application/json' -H 'Idempotency-Key: calculator-1' \
  -d '{"messages":[{"role":"user","content":"12*(3+4)"}]}' \
  "$base/sessions/$session_id/turns" | jq '{turnId, replayed, eventsUrl}'
```

HTTP 202 means the harness accepted the turn. Repeating that command returns
the original `turnId` and `replayed: true`. Use a fresh key for a new turn.
Reusing the key with a different prompt returns HTTP 409 `IDEMPOTENCY_CONFLICT`.

```sh
curl -fsSN "$base/sessions/$session_id/events"
```

The session's event stream replays retained events and stays open for future
turns. Look for `tool.completed` with `"text":"84"`, then `turn.completed`.
Press Ctrl+C to close the stream. To resume, send `Last-Event-ID` with the
last numeric `id:` you received. You can also read the final transcript and
delete the example session.

```sh
curl -fsS "$base/sessions/$session_id" | jq '.transcript'
curl -fsS -X DELETE "$base/sessions/$session_id"
```

Deletion returns HTTP 204. See the [harness endpoint list](../harness/README.md#api-요약)
for session listing and turn cancellation.

## Layout

| Path | Contents |
|---|---|
| `proto/circulus/v1alpha/*.proto` | Protobuf package `circulus.api.v1alpha`. These are the source of truth. |
| `generated/circulus/v1alpha/` | Go code from `protoc-gen-go`. Do not edit. |
| `generated/circulus/v1alpha/circulusv1alphaconnect/` | Go Connect code from `protoc-gen-connect-go`. Do not edit. |
| `descriptors/circulus.v1alpha.pb` and `.pb.sha256` | Compiled descriptor set and its SHA-256. |
| `json-schema/v1alpha/*.schema.json` | JSON Schema (draft 2020-12) documents, listed below. |
| `proto/check_contract.py` | Contract checker. `check_contract_test.py` holds its unit tests. |
| `proto/generate.sh` | Regenerates the descriptor and the Go code with pinned tools. |

The JSON Schemas are:

- `capabilities-response`
- `development-status`
- `doctor-report`
- `public-error`
- `release-manifest`
- `rpc-envelope`

## Services

| Service | File | Go implementation |
|---|---|---|
| `ControlService` | `common.proto` | server and client in `internal/controlrpc`; `internal/sandboxrpc` also serves it on the sandbox socket |
| `SandboxProcessService` | `sandbox.proto` | server and client in `internal/sandboxrpc` |
| `ReferenceWorkloadService` | `session.proto` | reference-only, in `internal/controlrpc`; no command enables it |
| `ExecutionProviderService` | `sandbox.proto` | none yet |
| `SessionStateService` | `session.proto` | none yet |
| `WorkspaceStateService` | `workspace.proto` | none yet |

Go code also uses messages from all four files directly, for example
`AgentCheckpoint` from `session.proto`.

## Terminal process results

`SandboxProcessService.Attach` sends the same `ProcessResult` in its exit
event that `Wait` returns in its response. This also applies when replaying
the exit after a disconnect. `Wait.state` equals `result.state`.

Check the state before interpreting the command exit code. `EXITED` includes
normal nonzero exits, signals, cancellations and timeouts. `FAILED` carries
a failure category for runner failures, output limits or fencing. A runner
can fail during cleanup after the command has already exited with code zero.
The service keeps raw runner diagnostics local.

Regenerate the descriptor and update both peers together when changing
this contract.

## Descriptor digest

The SHA-256 in `descriptors/circulus.v1alpha.pb.sha256` is also hard-coded in
these files:

- `internal/controlrpc/protocol.go`
- `internal/sandboxrpc/protocol.go`
- `internal/doctoruds/probe_linux.go`
- `cmd/platformctl/main_test.go`

Peers reject a handshake whose descriptor digest differs. `generate.sh` does
not update these copies, so update them by hand after the descriptor changes.
Refresh the descriptor-dependent fixture in
`internal/sandboxrpc/protocol_vectors_test.go` at the same time.

## Check and regenerate

```sh
python3 api/proto/check_contract.py                 # validate; checks that the descriptor is current
python3 -m unittest api.proto.check_contract_test   # run from the repository root
api/proto/generate.sh                               # regenerate descriptor, digest and Go code
```

`check_contract.py` needs `protoc` and the Python `protobuf` package. If the
`jsonschema` package is missing, it skips the steps that use it.

`generate.sh` requires `protoc` to report exactly `libprotoc 3.21.12` (pinned
in `.tool-versions`). It installs `protoc-gen-go` v1.36.10 and
`protoc-gen-connect-go` v1.19.1 into a temporary directory. It then runs the
checker against the previous descriptor to check backward compatibility, and
finally runs `gofmt` on the generated tree.
