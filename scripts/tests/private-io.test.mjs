import assert from "node:assert/strict";
import { chmodSync, existsSync, linkSync, lstatSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

import { parseArguments, readPrivateFile, requireAbsentOutput, sha256, writePrivateDirectory } from "../lib/private-io.mjs";

const linuxOnly = { skip: process.platform === "linux" ? false : "the output directory is pinned through /proc/self/fd" };

function invalid() { throw new Error("invalid fixture input"); }

function temporary(t) {
  const directory = mkdtempSync(path.join(tmpdir(), "circulusd-private-io-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

test("arguments are exactly --config and --output with canonical absolute paths", () => {
  assert.deepEqual(parseArguments(["--output", "/a/out", "--config", "/a/config.json"], invalid),
    { configuration: "/a/config.json", output: "/a/out" });
  for (const input of [
    [], ["--config", "/a/c"], ["--config", "/a/c", "--config", "/a/d"], ["--config", "/a/c", "--other", "/a/o"],
    ["--config", "relative", "--output", "/a/o"], ["--config", "/a/../c", "--output", "/a/o"],
    ["--config", "/a/c", "--output", "/"], ["--config", "/a/c\n", "--output", "/a/o"],
  ]) {
    assert.throws(() => parseArguments(input, invalid), /invalid fixture input/);
  }
});

test("a private file is read only when it is an owned single-link 0400/0600 regular file within the limit", (t) => {
  const directory = temporary(t);
  const file = path.join(directory, "config.json");
  writeFileSync(file, "12345678", { mode: 0o600 });
  let lent;
  assert.equal(readPrivateFile(file, 8, invalid, (bytes) => { lent = bytes; return sha256(bytes); }), sha256("12345678"));
  assert.deepEqual([...lent], Array.from({ length: 8 }, () => 0), "the buffer is zeroed after use");
  assert.throws(() => readPrivateFile(file, 7, invalid, () => "read"), /invalid fixture input/);
  chmodSync(file, 0o644);
  assert.throws(() => readPrivateFile(file, 8, invalid, () => "read"), /invalid fixture input/);
  chmodSync(file, 0o400);
  assert.equal(readPrivateFile(file, 8, invalid, () => "read"), "read");
  const hard = path.join(directory, "hard");
  linkSync(file, hard);
  assert.throws(() => readPrivateFile(file, 8, invalid, () => "read"), /invalid fixture input/);
  rmSync(hard);
  const link = path.join(directory, "link");
  symlinkSync(file, link);
  assert.throws(() => readPrivateFile(link, 8, invalid, () => "read"), { code: "ELOOP" });
});

test("an output must be absent and its parent must not be writable by others", (t) => {
  const directory = temporary(t);
  requireAbsentOutput(path.join(directory, "new"), invalid);
  assert.throws(() => requireAbsentOutput(directory, invalid), /invalid fixture input/);
  chmodSync(directory, 0o777);
  assert.throws(() => requireAbsentOutput(path.join(directory, "new"), invalid), /invalid fixture input/);
  chmodSync(directory, 0o700);
});

test("an output directory is written owner-only", linuxOnly, (t) => {
  const output = path.join(temporary(t), "output");
  writePrivateDirectory(output, { "bundle.mjs": new TextEncoder().encode("export {};\n"), "manifest.json": "{}\n" }, invalid);
  assert.equal(lstatSync(output).mode & 0o7777, 0o700);
  assert.deepEqual(readdirSync(output).sort(), ["bundle.mjs", "manifest.json"]);
  for (const name of readdirSync(output)) assert.equal(lstatSync(path.join(output, name)).mode & 0o7777, 0o600);
  assert.equal(readFileSync(path.join(output, "manifest.json"), "utf8"), "{}\n");
  // An existing output is never overwritten or removed.
  assert.throws(() => writePrivateDirectory(output, { "other.json": "{}\n" }, invalid), { code: "EEXIST" });
  assert.deepEqual(readdirSync(output).sort(), ["bundle.mjs", "manifest.json"]);
});

test("a failed write removes the directory it created so the same path can be used again", linuxOnly, (t) => {
  const output = path.join(temporary(t), "output");
  // The second file cannot be created: its directory does not exist.
  assert.throws(() => writePrivateDirectory(output, { "first.json": "{}\n", "missing/second.json": "{}\n" }, invalid), { code: "ENOENT" });
  assert.equal(existsSync(output), false);
  writePrivateDirectory(output, { "first.json": "{}\n" }, invalid);
  assert.deepEqual(readdirSync(output), ["first.json"]);
});

test("the prepare-native commands use the shared file handling instead of their own copies", () => {
  for (const name of ["prepare-native-pi.mjs", "prepare-native-state-app.mjs", "prepare-native-storage.mjs"]) {
    const source = readFileSync(new URL(`../${name}`, import.meta.url), "utf8");
    assert.match(source, /from "\.\/lib\/private-io\.mjs"/, name);
    assert.doesNotMatch(source, /from "node:fs"/, `${name} must not open, read or write files itself`);
  }
});
