import { createHash } from 'node:crypto';
import { constants, createReadStream, createWriteStream } from 'node:fs';
import { chmod, lstat, open } from 'node:fs/promises';
import { createServer } from 'node:net';
import { dirname, isAbsolute, normalize } from 'node:path';
import { Readable, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { checkSupport, createKernel, probeDistro } from 'unkernel';

const MiB = 1024 * 1024;
const archiveLimit = 64 * MiB;
const daemonPath = '/run/circulusd/boot/sandboxd';
const manifestPath = '/run/circulusd/boot/commands.json';
const guestCgroup = '/sys/fs/cgroup/circulusd-tools';
const root = { user: 'root', cwd: '/' };

async function bounded(stream, limit) {
  const chunks = [];
  let length = 0;
  for await (const chunk of stream) {
    length += chunk.length;
    if (length > limit) throw new Error('input exceeds its size limit');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, length);
}

async function localBytes(path, limit, digest) {
  if (!isAbsolute(path) || normalize(path) !== path) throw new Error('invalid artifact path');
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size <= 0 || stat.size > limit) throw new Error('invalid artifact size or type');
    // Hash precisely the immutable bytes later booted, even if the source path changes.
    const bytes = await bounded(file.createReadStream({ autoClose: false }), limit);
    if (digest !== undefined && `sha256:${createHash('sha256').update(bytes).digest('hex')}` !== digest) {
      throw new Error('artifact digest mismatch');
    }
    if (bytes.length !== stat.size) throw new Error('artifact length changed');
    return bytes;
  } finally {
    await file.close();
  }
}

function distroDisk(bytes) {
  const info = probeDistro(bytes);
  if (info?.fs !== 'erofs' || info.label !== 'kwroot' || bytes.length % 512 !== 0) {
    throw new Error('expected an unkernel kwroot EROFS image');
  }
  return {
    size: bytes.length,
    readOnly: true,
    read(offset, views) {
      for (const view of views) {
        if (!Number.isSafeInteger(offset) || offset < 0 || offset + view.length > bytes.length) {
          throw new Error('invalid guest disk read');
        }
        view.set(bytes.subarray(offset, offset + view.length));
        offset += view.length;
      }
    },
    write() { throw new Error('guest distro is read-only'); },
  };
}

async function guestExec(vm, executable, args, input) {
  const result = await vm.exec(executable, args, { ...root, input });
  if (result.exitCode !== 0) throw new Error(`guest setup failed (${result.exitCode}): ${result.stderr.slice(0, 512)}`);
}

function guestShell(vm, script) {
  return guestExec(vm, '/bin/sh', ['-ec', script]);
}

function forward(vm, socket) {
  const cancellation = new AbortController();
  socket.on('error', () => socket.destroy());
  socket.once('close', () => cancellation.abort());
  return (async () => {
    const relay = await vm.spawn(daemonPath, ['--unkernel-relay'], { ...root, pty: false });
    try {
      const options = { signal: cancellation.signal };
      // A half-close on either stream must leave the opposite direction readable.
      await Promise.all([
        pipeline(socket, Writable.fromWeb(relay.stdin), options),
        pipeline(Readable.fromWeb(relay.stdout), socket, options),
        relay.stderr.cancel(),
      ]);
    } finally {
      relay.close();
      socket.destroy();
    }
  })();
}

async function exportWorkspace(vm, daemon) {
  daemon.kill('SIGKILL');
  await daemon.ended;
  // Stop the entire descendant tree, including forked children which changed process group.
  // Remounting the dedicated tmpfs read-only also rejects outstanding writable references.
  await guestShell(vm, `
    echo 1 > ${guestCgroup}/cgroup.kill
    mount -o remount,bind,ro,nosuid,nodev /workspace
  `);
  const exporter = await vm.spawn(daemonPath, ['--unkernel-export'], { ...root, pty: false });
  const output = createWriteStream(null, { fd: 4, autoClose: true });
  let length = 0;
  try {
    await Promise.all([
      pipeline(Readable.fromWeb(exporter.stdout), async function* (source) {
        for await (const chunk of source) {
          length += chunk.length;
          if (length > archiveLimit) throw new Error('workspace export exceeds its limit');
          yield chunk;
        }
      }, output),
      exporter.stdin.close(),
      exporter.stderr.cancel(),
    ]);
    const result = await exporter.ended;
    if (result.type !== 'exit' || result.code !== 0 || length === 0) throw new Error('guest tar export failed');
  } finally {
    exporter.close();
    output.destroy();
  }
}

async function run() {
  const support = await checkSupport();
  if (!support.ok) throw new Error(support.problems.join(', '));
  if (process.argv.length === 3 && process.argv[2] === '--probe') return;
  if (process.argv.length !== 2) throw new Error('unknown launcher argument');
  const [configBytes, nonce] = await Promise.all([
    bounded(process.stdin, 32 * 1024), bounded(createReadStream(null, { fd: 3 }), 32),
  ]);
  const config = JSON.parse(configBytes);
  if (nonce.length !== 32 || !Number.isSafeInteger(config.generation) || config.generation < 1 ||
      !Number.isInteger(config.memoryMiB) || config.memoryMiB < 128 || config.memoryMiB > 512 ||
      !['read-only', 'read-write'].includes(config.workspaceAccess) ||
      typeof config.sandboxId !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(config.environmentDigest)) {
    throw new Error('invalid launch configuration');
  }
  if (!isAbsolute(config.socketPath) || normalize(config.socketPath) !== config.socketPath) throw new Error('invalid socket path');
  const parent = await lstat(dirname(config.socketPath));
  if (!parent.isDirectory() || parent.uid !== process.getuid() || (parent.mode & 0o077) !== 0) throw new Error('socket directory must be private');
  const artifacts = {};
  for (const [name, limit] of [['kernel', 64 * MiB], ['rootfs', 256 * MiB], ['sandboxd', 64 * MiB], ['commandManifest', MiB]]) {
    const digest = config[`${name}Digest`];
    if (!/^sha256:[0-9a-f]{64}$/.test(digest)) throw new Error(`missing ${name} digest`);
    artifacts[name] = await localBytes(config[`${name}Path`], limit, digest);
  }
  const archive = config.workspaceArchivePath ? await localBytes(config.workspaceArchivePath, archiveLimit) : null;
  process.umask(0o077);
  const vm = await createKernel({ kernel: artifacts.kernel, distro: distroDisk(artifacts.rootfs),
    cpus: 1, memoryMiB: config.memoryMiB });
  const sockets = new Set();
  const server = createServer({ allowHalfOpen: true }, (socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    void forward(vm, socket).catch(() => socket.destroy());
  });
  server.maxConnections = 16;
  let finalizing = false;
  try {
    await guestShell(vm, `
      umask 077
      mkdir -p /run/circulusd/boot /run/circulusd/control /run/circulusd/projection /workspace
      chmod 700 /run/circulusd /run/circulusd/boot /run/circulusd/control
      mount -t tmpfs -o nosuid,nodev,mode=0700,size=64m,nr_inodes=16385 tmpfs /run/circulusd/projection
      echo 2 > /proc/sys/kernel/randomize_va_space
      test -e /sys/fs/cgroup/cgroup.controllers || mount -t cgroup2 cgroup2 /sys/fs/cgroup
      mkdir ${guestCgroup}
      test -e ${guestCgroup}/cgroup.kill
    `);
    // The bootstrap mount serves only these two in-memory, digest-verified files and is
    // removed before sandboxd starts. The guest never receives a host filesystem handle.
    const staging = await vm.mount('/run/circulusd/input', { sandboxd: artifacts.sandboxd, 'commands.json': artifacts.commandManifest }, { readOnly: true });
    try {
      await guestShell(vm, `
        cp /run/circulusd/input/sandboxd ${daemonPath}
        chmod 500 ${daemonPath}
        cp /run/circulusd/input/commands.json ${manifestPath}
        chown 1001:1001 ${manifestPath}
        chmod 400 ${manifestPath}
      `);
    } finally {
      await staging.unmount();
    }
    if (archive) {
      await guestExec(vm, daemonPath, ['--unkernel-import'], archive);
    } else {
      await guestShell(vm, 'mkdir -m 0700 /run/circulusd/projection/tree; chown 1000:1000 /run/circulusd/projection/tree');
    }
    // The privileged backing path is outside the tool's traversable directory tree.
    await guestShell(vm, 'mount -o bind /run/circulusd/projection/tree /workspace');
    if (config.workspaceAccess === 'read-only') await guestShell(vm, 'mount -o remount,bind,ro,nosuid,nodev /workspace');
    const daemon = await vm.spawn('/bin/sh', ['-ec', 'exec "$@" 3<&0 </dev/null', 'circulusd', daemonPath,
      '--sandbox-id', config.sandboxId, '--generation', String(config.generation), '--backend', 'unkernel',
      '--execution-environment-digest', config.environmentDigest, '--protocol-version', '1',
      '--allow-client-uid', '0', '--command-manifest', manifestPath, '--command-manifest-owner-uid', '1001',
      '--process-cgroup-root', guestCgroup], { ...root, pty: false });
    const daemonError = bounded(Readable.fromWeb(daemon.stderr), 4096).catch(() => Buffer.from('guest diagnostic exceeded its limit'));
    void daemon.stdout.cancel();
    const writer = daemon.stdin.getWriter();
    try { await writer.write(nonce); await writer.close(); } finally { nonce.fill(0); writer.releaseLock(); }
    const unexpectedExit = daemon.ended.then(async () => {
      if (!finalizing) throw new Error(`guest sandboxd exited: ${(await daemonError).toString().slice(0, 512)}`);
    });
    const lifetime = new Promise((resolve, reject) => {
      server.once('error', reject);
      process.once('SIGUSR1', () => {
        if (finalizing || config.workspaceAccess !== 'read-write') return reject(new Error('invalid export request'));
        finalizing = true;
        server.close();
        for (const socket of sockets) socket.destroy();
        void exportWorkspace(vm, daemon).then(() => process.stdout.write('EXPORTED\n', resolve), reject);
      });
    });
    const serving = async () => {
      await guestShell(vm, 'while ! test -S /run/circulusd/control/control.sock; do sleep 0.05; done');
      await new Promise((resolve, reject) => { server.once('error', reject); server.listen(config.socketPath, resolve); });
      await chmod(config.socketPath, 0o600);
      process.stdout.write('READY\n');
      await lifetime;
    };
    // After deliberate daemon termination, its exit no longer ends the launcher before export.
    await Promise.race([serving(), unexpectedExit.then(() => lifetime), vm.exited.then(() => { throw new Error('guest stopped'); })]);
  } finally {
    nonce.fill(0);
    server.close();
    for (const socket of sockets) socket.destroy();
    vm.stop();
  }
}

try {
  await run();
} catch (error) {
  console.error(`unkernel launcher: ${error.message}`);
  process.exitCode = 1;
}
