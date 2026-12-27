# @circulusd/session-host

This is the session host that loads a verified runtime revision into a Pi
Worker and drives one turn at a time through an agent engine. The whole
implementation is `src/index.ts`.

## What it does

- **Construction.** `new SessionHost({ loader, verifier, bindings, limits?,
  checkpointBlobs? })` takes these inputs:
  - a `WorkerLoader`, the dynamic Worker loader;
  - a `RuntimeVerifier`;
  - exactly seven broker bindings: `STATE`, `WORKSPACE`, `MODEL`, `MCP`,
    `EXECUTOR`, `ARTIFACTS` and `EVENTS`. The host retains the validated
    stubs even if the caller later reassigns fields in its binding map.

  Optional `limits` bound module counts and sizes, authority, event and
  checkpoint payload sizes, and how long the host waits for the engine's next
  event (`maximumEngineEventWaitMs`, 60 s; the drive then fails with
  `ENGINE_TIMEOUT`) and for a best-effort `abortTurn` (`maximumAbortWaitMs`,
  5 s). Checkpoint blob reads have their own deadline
  (`maximumCheckpointReadWaitMs`, 30 s). A timeout releases admission with
  `CHECKPOINT_UNAVAILABLE`. A late payload cannot start the engine.
- **`load(runtime)`** validates a `RuntimeRevision` and has the verifier check
  it. The revision includes the session ID, the runtime revision digest, the
  Pi adapter ABI, the compatibility date and flags, the main module and
  modules, and the `cpuMs` and `subRequests` limits. `load` then obtains the
  Worker from the loader.
- **`startTurn` and `resumeTurn`** drive an `AgentEngine`. Durable events go to
  a `DurableEventCommitter`, and ephemeral events go to an
  `EphemeralEventSink`. A turn is admitted once per session and turn ID (the
  checkpoint's `sessionId` and `turnId`) across all engines of the host, so a
  second engine object cannot drive the same turn concurrently. The host
  checks explicit turn and session identities before committing a checkpoint.
  An engine admitted without a session ID cannot start emitting checkpoints
  with a named session.
  Each pull counts toward `maximumEvents`, including dropped deltas. If the
  last allowed event is a checkpoint or delta, the host stops with
  `EVENT_BUDGET_EXCEEDED` before another pull can start a new step.
  A delivery that outlives `maximumEphemeralDeliveryMs` pauses
  the sink: later deltas are dropped rather than queued, and delivery resumes
  once the late delivery settles. A failed delivery stops the sink for the
  rest of the drive. The result's `ephemeralDeltasDropped` counts the deltas
  not delivered.

## When a commit reply is lost

The host passes a frozen attempt identity to `commit(event, attempt)`. It
contains the turn ID, a fresh execution ID and the one-based event index
within that execution, counting ephemeral deltas. A committer that supports
recovery must bind this identity to the event and its receipt in the same
durable operation, under the current Session authority.

After `maximumCommitWaitMs` (30 s), the host makes at most one read-only
`lookupCommit(attempt, event)` call. The adapter must verify the exact
event against the durable record and return the stored identity. Only a
matching receipt lets the drive continue. The host never resends the write.

If lookup is unavailable, fails, mismatches or exceeds
`maximumCommitLookupWaitMs` (5 s), the drive releases admission after a
bounded abort and raises `UnconfirmedCommitError` with code
`DURABLE_COMMIT_UNKNOWN` and the attempt identity. The write can still
finish. Reconcile the authoritative Session state before retrying, and
fence late writes against the expected checkpoint. An explicit rejection
from `commit` continues to report `DURABLE_COMMIT_FAILED`.

`workers/pi-runtime` provides the engine implementation,
`LowLevelPiSessionHostAdapter`. The package has no build step. `exports` points
at `src/index.ts`.

## Contract

Checkpoints and events use the types in `@circulusd/protocol-types`.
`test/session-host.test.ts` reads the shared runtime identity vector
`packages/protocol-types/fixtures/runtime-identity-v1.json`. Go's
`internal/agent` tests check the same vector.

## Test

```sh
pnpm --filter @circulusd/session-host test    # vitest, runs in Node
pnpm --filter @circulusd/session-host check   # tsc
```

The tests replace the `cloudflare:workers` module with
`workers/state-app/test/cloudflare-workers.ts` (see `vitest.config.ts`).
