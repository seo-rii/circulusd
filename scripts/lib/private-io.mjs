// Path, argument and private-file handling shared by the prepare-native-*.mjs
// commands. Each command reads one owner-only configuration file and writes
// one new owner-only output directory; the rules for both live here so the
// commands cannot drift apart.
//
// Every function takes the caller's `invalid` function, which throws the
// caller's own generic error: nothing here may put a path, a file's content
// or a filesystem error into a message, because any of them can be private.
import { createHash } from "node:crypto";
import { constants, closeSync, fchmodSync, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

export const sha256 = (value) => `sha256:${createHash("sha256").update(value).digest("hex")}`;

/** An absolute, normalized path below the root with no control characters. */
export function canonicalPath(value, invalid) {
  if (typeof value !== "string" || !path.isAbsolute(value) || path.normalize(value) !== value ||
      value === path.parse(value).root || [...value].some((character) => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127)) invalid();
  return value;
}

/** Exactly `--config <path> --output <path>`, in either order, each once. */
export function parseArguments(input, invalid) {
  if (input.length !== 4) invalid();
  const retained = {};
  for (let index = 0; index < input.length; index += 2) {
    const flag = input[index];
    if (!["--config", "--output"].includes(flag) || Object.hasOwn(retained, flag)) invalid();
    retained[flag] = canonicalPath(input[index + 1], invalid);
  }
  if (!retained["--config"] || !retained["--output"]) invalid();
  return { configuration: retained["--config"], output: retained["--output"] };
}

function statIdentity(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.size === right.size &&
    left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs;
}

/**
 * Reads a regular file that this user owns, with one link and mode 0400 or
 * 0600, without following a symlink, and passes its bytes to `use`. The file
 * must not change while it is read. The buffer is zeroed before returning, so
 * `use` must copy whatever it keeps.
 */
export function readPrivateFile(filename, maximumBytes, invalid, use) {
  const fd = openSync(filename, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  const bytes = Buffer.alloc(maximumBytes + 1);
  try {
    const before = fstatSync(fd, { bigint: true });
    if (!before.isFile() || before.uid !== BigInt(process.getuid()) || before.nlink !== 1n ||
        ![0o400, 0o600].includes(Number(before.mode & 0o7777n)) || before.size > BigInt(maximumBytes)) invalid();
    let offset = 0;
    while (offset < bytes.byteLength) {
      const amount = readSync(fd, bytes, offset, bytes.byteLength - offset, null);
      if (amount === 0) break;
      offset += amount;
    }
    if (offset > maximumBytes || BigInt(offset) !== before.size ||
        !statIdentity(before, fstatSync(fd, { bigint: true }))) invalid();
    return use(bytes.subarray(0, offset));
  } finally { bytes.fill(0); closeSync(fd); }
}

/** The output must not exist, and its parent must be this user's directory, not writable by others. */
export function requireAbsentOutput(output, invalid) {
  try { lstatSync(output); invalid(); }
  catch (error) { if (error.code !== "ENOENT") throw error; }
  const parent = lstatSync(path.dirname(output));
  if (!parent.isDirectory() || parent.isSymbolicLink() || parent.uid !== process.getuid() ||
      (parent.mode & 0o022) !== 0) invalid();
}

/**
 * Creates `output` (mode 0700) and writes `files` (name -> string or bytes,
 * mode 0600) into it, each synced, then syncs the directory. On any failure
 * the directory this call created is removed, so a retry can use the same path.
 */
export function writePrivateDirectory(output, files, invalid) {
  let directoryFd, directoryIdentity;
  try {
    mkdirSync(output, { mode: 0o700 });
    directoryIdentity = lstatSync(output);
    directoryFd = openSync(output, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    const retained = fstatSync(directoryFd);
    if (!retained.isDirectory() || retained.uid !== process.getuid() ||
        retained.dev !== directoryIdentity.dev || retained.ino !== directoryIdentity.ino) invalid();
    fchmodSync(directoryFd, 0o700);
    for (const [name, contents] of Object.entries(files)) {
      // Pin the created directory while writing. A renamed path must not send
      // a secret-bearing file into a substituted directory.
      const fd = openSync(`/proc/self/fd/${directoryFd}/${name}`,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      try { fchmodSync(fd, 0o600); writeFileSync(fd, contents); fsyncSync(fd); }
      finally { closeSync(fd); }
    }
    fsyncSync(directoryFd);
  } catch (error) {
    if (directoryIdentity) {
      try {
        const current = lstatSync(output);
        if (current.dev === directoryIdentity.dev && current.ino === directoryIdentity.ino) {
          rmSync(output, { recursive: true, force: true });
        }
      } catch { /* A changed output path must never be removed. */ }
    }
    throw error;
  } finally { if (directoryFd !== undefined) closeSync(directoryFd); }
}
