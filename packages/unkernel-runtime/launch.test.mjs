import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buffer } from 'node:stream/consumers';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const launch = fileURLToPath(new URL('./launch.mjs', import.meta.url));

// The caller controls both the file path and its expected identity. Altered bytes must
// fail before WASM compilation, guest startup, or publishing a control endpoint.
test('rejects a mismatched boot artifact before exposing a socket', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'circulusd-unkernel-'));
  try {
    const kernel = join(directory, 'kernel.wasm');
    await writeFile(kernel, 'different bytes');
    const child = spawn(process.execPath, [launch], { stdio: ['pipe', 'pipe', 'pipe', 'pipe'] });
    const result = new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', resolve);
    });
    child.stdio[3].end(Buffer.alloc(32, 7));
    child.stdin.end(JSON.stringify({
      sandboxId: 'sandbox_AAAAAAAAAAAAAAAAAAAAAAAAAA', generation: 1,
      environmentDigest: `sha256:${'1'.repeat(64)}`, workspaceAccess: 'read-write',
      memoryMiB: 256, socketPath: join(directory, 'control.sock'),
      kernelPath: kernel, kernelDigest: `sha256:${'2'.repeat(64)}`,
    }));
    const [exitCode, stdout, stderr] = await Promise.all([result, buffer(child.stdout), buffer(child.stderr)]);
    assert.equal(exitCode, 1);
    assert.equal(stdout.length, 0);
    assert.match(stderr.toString(), /artifact digest mismatch/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
