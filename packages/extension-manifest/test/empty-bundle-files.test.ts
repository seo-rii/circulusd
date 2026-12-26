import { describe, expect, it } from "vitest";

import {
  compileExtensionManifest,
  computeExtensionContentDigest,
  type ExtensionBundleFiles,
} from "../src/index.ts";

function manifest() {
  return {
    apiVersion: "pi.platform/v1alpha2",
    kind: "Extension",
    metadata: {
      id: "official/empty-files",
      version: "1.0.0",
      publisher: "platform",
      digest: `sha256:${"0".repeat(64)}`,
    },
    runtime: { compatibility: "worker", entry: "index.mjs", piApiVersion: "v1", priority: 0 },
    configuration: { schema: "config.json", defaults: {} },
    hooks: [],
    tools: [],
    permissions: {
      workspace: { read: false, write: false },
      execution: { required: false, commands: [], packages: [] },
      network: { mode: "none" },
      mcp: { servers: [] },
      secrets: [],
    },
    state: { scope: "session", schemaVersion: 1, migrationsFrom: [] },
    execution: { supportedBackends: ["nsjail"] },
    security: {
      requestedMinimumAgentIsolation: { processScope: "shared", outerIsolation: "none" },
    },
  };
}

async function compile(modules: ExtensionBundleFiles) {
  const raw = manifest();
  const files = { "config.json": '{"type":"object"}', ...modules };
  raw.metadata.digest = await computeExtensionContentDigest(raw, files);
  return compileExtensionManifest(raw, files);
}

describe("empty bundle file representations", () => {
  it("compiles an empty entry identically as a string and bytes", async () => {
    const bytes = await compile({ "index.mjs": new Uint8Array() });
    const string = await compile({ "index.mjs": "" });

    expect(string).toEqual(bytes);
    expect(string.moduleGraph).toEqual([
      { path: "index.mjs", imports: [], digest: expect.any(String) },
    ]);
  });

  it("compiles an empty imported module identically as a string and bytes", async () => {
    const entry = 'import "./empty.mjs";';
    const bytes = await compile({ "index.mjs": entry, "empty.mjs": new Uint8Array() });
    const string = await compile({ "index.mjs": entry, "empty.mjs": "" });

    expect(string).toEqual(bytes);
    expect(string.moduleGraph.map(({ path, imports }) => ({ path, imports }))).toEqual([
      { path: "empty.mjs", imports: [] },
      { path: "index.mjs", imports: ["empty.mjs"] },
    ]);
  });

  it("includes an empty asset identically as a string and bytes", async () => {
    const entry = "export const answer = 42;";
    const bytes = await compile({ "index.mjs": entry, "empty.txt": new Uint8Array() });
    const string = await compile({ "index.mjs": entry, "empty.txt": "" });

    expect(string).toEqual(bytes);
    expect(string.contentDigest).not.toBe((await compile({ "index.mjs": entry })).contentDigest);
  });

  it("keeps required manifest strings non-empty", async () => {
    const raw = manifest();
    raw.metadata.publisher = "";

    await expect(computeExtensionContentDigest(raw, {
      "index.mjs": "",
      "config.json": '{"type":"object"}',
    })).rejects.toThrow(/publisher.*must be a non-empty string/);
  });

  it("keeps the per-file UTF-8 byte limit for string contents", async () => {
    await expect(compile({
      "index.mjs": "export const answer = 42;",
      "oversized.txt": "é".repeat(524_289),
    })).rejects.toThrow(/must not exceed 1048576/);
  });

  it.each(["\udc00", "\ud800", "text\udbff", "\ud800a"])("rejects an isolated Unicode surrogate in %j", async (text) => {
    await expect(compile({
      "index.mjs": "export const answer = 42;",
      "invalid.txt": text,
    })).rejects.toThrow(/Unicode scalar values/);
  });

  it("reads a byte view's actual slice, without invoking user-defined iteration or length", async () => {
    const view = new Uint8Array([0, 1, 2, 3]).subarray(1, 3);
    Object.defineProperties(view, {
      [Symbol.iterator]: { get() { throw new Error("unexpected iterator access"); } },
      byteLength: { get() { throw new Error("unexpected byteLength access"); } },
    });
    const digest = (asset: Uint8Array) => computeExtensionContentDigest(manifest(), {
      "index.mjs": "", "config.json": "{}", "asset.bin": asset,
    });
    expect(await digest(view)).toBe(await digest(new Uint8Array([1, 2])));
  });

  it("reports the file path for a detached byte view", async () => {
    const asset = new Uint8Array([1, 2]);
    structuredClone(asset, { transfer: [asset.buffer] });
    await expect(compile({ "index.mjs": "", "asset.bin": asset }))
      .rejects.toMatchObject({ name: "ExtensionManifestError", path: '$files["asset.bin"]' });
  });

  it("checks the byte limit before reading a supplied iterator", async () => {
    const asset = new Uint8Array(1_048_577);
    Object.defineProperty(asset, Symbol.iterator, { value: () => [1][Symbol.iterator]() });
    await expect(compile({ "index.mjs": "", "large.bin": asset }))
      .rejects.toThrow(/large\.bin.*must not exceed 1048576/);
  });
});
