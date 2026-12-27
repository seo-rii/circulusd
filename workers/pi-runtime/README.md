# @circulusd/pi-runtime

This is the Pi agent runtime that runs inside a disposable Pi Worker. It wraps
`@earendil-works/pi-agent-core` 1.8.0 in an engine that exchanges canonical
checkpoints and engine step results. Those formats are defined in
`@circulusd/protocol-types`.

## Import a Pi runtime extension

For an application embedding `LowLevelPiAgentEngine`, export a registration from
a trusted local module. Declare `"@circulusd/pi-runtime": "workspace:*"` in
the importing workspace package's dependencies and run `pnpm install` at the
repository root.

`turn-log.ts`

```ts
import { defineExtension } from "@circulusd/pi-runtime";

export default defineExtension({
  id: "local/turn-log",
  create() {
    return {
      async beforeTurn({ sessionId, turnId }) {
        console.info("Starting turn", sessionId, turnId);
      },
    };
  },
});
```

`session-engine.ts`

```ts
import {
  LowLevelPiAgentEngine,
  type AgentCoreFactory,
  type EngineIdentity,
} from "@circulusd/pi-runtime";
import turnLog from "./turn-log.ts";

export function createSessionEngine(identity: EngineIdentity, core: AgentCoreFactory) {
  return new LowLevelPiAgentEngine(identity, core, { extensions: [turnLog] });
}
```

The engine calls each factory once when it initializes. Keep instance state
inside `create()` so each new engine starts fresh. Extensions default to
priority `0`, an empty tool list, and no permission to patch request or result
fields. Set `priority`, `tools`, `configuration`, or `patchableFields` on the
definition as needed. Constructor registrations and calls to
`engine.registerExtension(registration)` share the same lifecycle. Register
before initialization or the first step. Hooks run in ascending priority,
then extension ID order.

Both `initialize` and `beforeAgentStart` receive a shared `signal` for startup.
Use it to cancel pending work if initialization times out or the first step is
interrupted during startup. The engine skips remaining startup hooks, even if
an earlier hook finishes later. A failed initialization requires a new engine.

The example uses circulusd's lifecycle hooks. To run a Pi coding-agent plugin
that registers text tools with `pi.registerTool(...)`, use the [local harness
adapter](../../harness/README.md#pi-tool-plugins). Plugins that subscribe through
`pi.on(...)` need to map their event handlers to the corresponding runtime hooks.
For an offline registry bundle, use the [extension manifest compiler](../../packages/extension-manifest/README.md).
The embedding application supplies the runtime revision digest and must bind it
to the selected extension code and configuration when reconstructing an engine.

## Contents

- **`LowLevelPiAgentEngine`** (`src/engine.ts`) drives one session's turns
  through the Pi Agent Core adapter in `src/pi-agent-core-adapter.ts` (adapter
  ABI 2, state version 2).
- **`LowLevelPiSessionHostAdapter`** (`src/session-host-adapter.ts`) implements
  the `AgentEngine` interface of `workers/session-host`.
- **Codecs:**
  - `$pi.number.v1` JSON numbers (`src/pi-json-codec.ts`)
  - `pi-cost-decimal-v1` costs (`src/pi-cost-codec.ts`)
  - `pi-tool-details-json-v1` tool details (`src/pi-tool-details-codec.ts`)
- **Genesis and execution entrypoints** (`src/genesis-entrypoint.ts`,
  `src/execution-entrypoint.ts`). These are factories for the WorkerEntrypoint
  classes, and `scripts/prepare-native-pi.mjs` bundles them.
- **Runtime mapping verification** (`src/genesis-runtime-mapping.ts`,
  `src/execution-runtime-mapping.ts`).
- **Status.** `getPiWorkerdConformanceStatus()` returns `UNAVAILABLE`. Pi Agent
  Core with stock workerd has not passed the dynamic-worker, outbound-denial
  and isolate-separation gate.

The package has no build step. `exports` points at `src/index.ts`. The harness
(`harness/backend`) and the workerd conformance fixture
(`internal/conformance/workerd/fixture/pi-worker.entry.ts`) import it.

## Contract

These Go packages implement the same wire formats, and they share fixtures in
`packages/protocol-types/fixtures/`:

| Go package | TypeScript source |
|---|---|
| `internal/enginegenesis` | genesis wire and genesis runtime mapping |
| `internal/engineexecution` | execution runtime mapping |
| `internal/runtimemapping` | the runtime mapping document both mappings use, signed per domain |
| `internal/modelgateway` | `$pi.number.v1` tool arguments and `pi-cost-decimal-v1` session results |
| `internal/stateappcodec` | state-app Pi codec (`stateapp-pi-codec-v1.json`) |

## Test

```sh
pnpm --filter @circulusd/pi-runtime test    # vitest, runs in Node
pnpm --filter @circulusd/pi-runtime check   # tsc
```
