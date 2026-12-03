import { describe, expect, it } from "vitest";
import fixture from "../fixtures/version-ranges-v1.json";
import { computeExtensionContentDigest } from "../src/index.ts";

function manifest(version: string) {
  return {
    apiVersion: "pi.platform/v1alpha2",
    kind: "Extension",
    metadata: { id: "official/ranges", version: "1.0.0", publisher: "platform", digest: `sha256:${"0".repeat(64)}` },
    runtime: { compatibility: "worker", entry: "index.mjs", piApiVersion: "v1", priority: 0 },
    configuration: { schema: "config.json", defaults: {} },
    hooks: [],
    tools: [],
    permissions: {
      workspace: { read: false, write: false },
      execution: { required: true, commands: [], packages: [{ id: "python-runtime", version }] },
      network: { mode: "none" },
      mcp: { servers: [] },
      secrets: [],
    },
    state: { scope: "session", schemaVersion: 1, migrationsFrom: [] },
    execution: { supportedBackends: ["nsjail"] },
    security: { requestedMinimumAgentIsolation: { processScope: "shared", outerIsolation: "none" } },
  };
}

const files = { "index.mjs": "export const answer = 42;", "config.json": '{"type":"object"}' };

// internal/extensionregistry reads the same fixture and must agree.
describe("native package version ranges", () => {
  it.each(fixture.cases)("matches the shared Go/TS table: $range", async ({ range, valid }) => {
    const digest = computeExtensionContentDigest(manifest(range), files);
    if (valid) await expect(digest).resolves.toMatch(/^sha256:[0-9a-f]{64}$/);
    else await expect(digest).rejects.toThrow(/permissions\.execution\.packages\[0\]\.version/);
  });
});
