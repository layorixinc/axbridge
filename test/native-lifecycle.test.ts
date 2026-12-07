import { expect, test } from 'bun:test';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createNativeAssets } from '../src/runtime/assets';
import { createProcessSupervisor } from '../src/runtime/supervisor';
import { freePort, portClosed, until } from '../src/tunnel/native-http';
import { privateDirectory, writePrivate } from '../src/secrets/vault-files';

// Real child processes; no global process mocks or unrelated services.
test('asset digest mismatch never publishes an executable', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-assets-'));
  try {
    const assets = await createNativeAssets({ directory: join(root, 'cache'), entries: [{ engine: 'frpc', version: '0.72.0', bytes: new Uint8Array([1, 2]), sha256: '0'.repeat(64), notices: 'Apache-2.0' }] });
    await expect(assets.resolve('frpc')).rejects.toThrow('digest');
    await expect(readFile(join(root, 'cache', 'frpc-0.72.0.exe'))).rejects.toThrow();
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('owned child readiness, idempotent stop and startup exit are distinct', async () => {
  const bytes = await readFile(process.execPath);
  const executable = { engine: 'frpc' as const, path: process.execPath, version: Bun.version, sha256: new Bun.CryptoHasher('sha256').update(bytes).digest('hex') };
  const supervisor = createProcessSupervisor();
  const port = await freePort();
  const child = await supervisor.start(executable, ['-e', `Bun.serve({hostname:'127.0.0.1',port:${port},fetch:()=>new Response('owned')})`],
    signal => until(async () => !await portClosed(port), signal), new AbortController().signal);
  await child.ready;
  await Promise.all([child.stop(50), child.stop(50)]);
  expect(await portClosed(port)).toBe(true);
  const failed = await supervisor.start(executable, ['-e', 'process.exit(7)'], async signal => { await new Promise((_, reject) => signal.addEventListener('abort', () => reject(new Error('ended')), { once: true })); }, new AbortController().signal);
  await expect(failed.ready).rejects.toThrow();
  await failed.stop(50);
}, 30_000);

test('forced owner death closes its native guardian without affecting an unrelated listener', async () => {
  const port = await freePort();
  const root = await mkdtemp(join(tmpdir(), 'axbridge-owned-artifacts-'));
  const ownedDirectory = await privateDirectory(join(root, 'owned'), true);
  const artifact = join(ownedDirectory, `frpc-${crypto.randomUUID()}.jwt`);
  await writePrivate(artifact, new TextEncoder().encode('synthetic-private-artifact'));
  const unrelated = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => new Response('unrelated') });
  const source = `
    import { createProcessSupervisor } from ${JSON.stringify(new URL('../src/runtime/supervisor.ts', import.meta.url).href)};
    import { readFile } from 'node:fs/promises';
    const sha256=new Bun.CryptoHasher('sha256').update(await readFile(process.execPath)).digest('hex');
    const p=await createProcessSupervisor().start({engine:'frpc',path:process.execPath,version:Bun.version,sha256},
      ['-e',${JSON.stringify(`Bun.serve({hostname:'127.0.0.1',port:${port},fetch:()=>new Response('owned')})`)}],
      async signal=>{while(!signal.aborted){try{if((await fetch('http://127.0.0.1:${port}')).ok)return;}catch{}await Bun.sleep(25);}throw Error('ended');},
      new AbortController().signal, [${JSON.stringify(artifact)}]);
    await p.ready; console.log('ready'); await p.exited;
  `;
  const parent = Bun.spawn([process.execPath, '-e', source], { stdout: 'pipe', stderr: 'ignore' });
  try {
    const reader = parent.stdout.getReader();
    const output = await Promise.race([reader.read(), Bun.sleep(15_000).then(() => { throw new Error('Owned parent readiness deadline'); })]);
    expect(new TextDecoder().decode(output.value)).toContain('ready'); reader.releaseLock();
    expect(await portClosed(port)).toBe(false);
    if (process.platform === 'win32') {
      const killer = Bun.spawn([join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'), '-NoProfile', '-NonInteractive', '-Command', `Stop-Process -Id ${parent.pid} -Force`], { stdout: 'ignore', stderr: 'ignore' });
      expect(await killer.exited).toBe(0);
    } else process.kill(parent.pid, 'SIGKILL');
    await parent.exited;
    await until(() => portClosed(port), new AbortController().signal);
    await until(async () => { try { await readFile(artifact); return false; } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; return true; } }, new AbortController().signal);
    expect(await (await fetch(`http://127.0.0.1:${unrelated.port}`)).text()).toBe('unrelated');
  } finally { parent.kill(); await parent.exited; await unrelated.stop(true); await rm(root, { recursive: true, force: true }); }
}, 30_000);
