import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const root = fileURLToPath(new URL("../../../", import.meta.url));
// The only code that may call the runtime normalizer: it pins the result to
// Unicode 15.0.0 and enforces the non-starter limit.
const allowed = new Set(["packages/protocol-types/src/text.ts"]);
const skippedDirectories = new Set(["node_modules", "dist", "build", "coverage", ".wrangler", ".turbo"]);
const sourceFile = /\.(?:[cm]?[jt]s|tsx|jsx)$/u;
// String.prototype.normalize defaults to NFC.
const runtimeNfc = /\.normalize\(\s*(?:\)|(["'`])NFC\1)/u;

function sourceFiles(directory: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      if (!skippedDirectories.has(entry.name)) files.push(...sourceFiles(path));
    } else if (entry.isFile() && sourceFile.test(entry.name)) {
      files.push(path);
    }
  }
  return files;
}

describe("canonical text checks", () => {
  it("never call the runtime NFC outside protocol-types", () => {
    const offenders: string[] = [];
    let scanned = 0;
    for (const top of ["workers", "packages", "harness"]) {
      for (const path of sourceFiles(join(root, top))) {
        const name = relative(root, path).split("\\").join("/");
        if (allowed.has(name)) continue;
        scanned += 1;
        readFileSync(path, "utf8").split("\n").forEach((line, index) => {
          if (runtimeNfc.test(line)) offenders.push(`${name}:${index + 1}: ${line.trim()}`);
        });
      }
    }
    expect(scanned).toBeGreaterThan(100);
    // Runtime NFC follows the ICU Unicode version and accepts runs of
    // non-starters that Go rejects; use isCanonicalText or
    // normalizeCanonicalText from @circulusd/protocol-types instead.
    expect(offenders).toEqual([]);
  });
});
