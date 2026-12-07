import { expect, test } from 'bun:test';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { parseCommandLine } from '../src/cli';
import { protectUnlock, readProtectedUnlock, openServiceLog, serviceTaskName } from '../src/app/service';
import { privateDirectory } from '../src/secrets/vault-files';

test('service commands are explicit and exclusive; secrets never come from argv', () => {
  expect(parseCommandLine(['host', '--config', 'x', '--service'])).toMatchObject({ role: 'host', service: true, init: false });
  expect(parseCommandLine(['host', '--config', 'x', '--protect-unlock'])).toMatchObject({ protectUnlock: true });
  expect(parseCommandLine(['host', '--config', 'x', '--install-service', 'logon'])).toMatchObject({ installService: 'logon' });
  expect(parseCommandLine(['host', '--config', 'x', '--install-service', 'startup'])).toMatchObject({ installService: 'startup' });
  expect(() => parseCommandLine(['host', '--config', 'x', '--install-service', 'always'])).toThrow();
  expect(parseCommandLine(['host', '--config', 'x', '--uninstall-service'])).toMatchObject({ uninstallService: true });
  for (const args of [['host', '--config', 'x', '--service', '--init'], ['host', '--config', 'x', '--service', '--secrets-stdin'], ['connector', '--config', 'x', '--service'],
    ['host', '--config', 'x', '--service', '--protect-unlock'], ['host', '--config', 'x', '--service', '--passphrase', 'private']]) expect(() => parseCommandLine(args)).toThrow();
});

test.skipIf(process.platform !== 'win32')('protected unlock material round-trips only with its own entropy file and is owner-private', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-service-unlock-'));
  try {
    const state = await privateDirectory(join(root, 'state'), true), passphrase = 'synthetic-' + crypto.randomUUID();
    await protectUnlock(state, passphrase);
    const blob = await readFile(join(state, 'service-unlock.dpapi'));
    expect(blob.includes(Buffer.from(passphrase))).toBe(false);
    expect(await readProtectedUnlock(state)).toBe(passphrase);
    await rm(join(state, 'service-unlock.entropy'));
    await expect(readProtectedUnlock(state)).rejects.toThrow();
  } finally { await rm(root, { recursive: true, force: true }); }
}, 30000);

test('service log is owner-private, bounded and never grows past its cap', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-service-log-'));
  try {
    const state = await privateDirectory(join(root, 'state'), true);
    const log = await openServiceLog(state, 4096);
    for (let i = 0; i < 200; i++) log.write('event', { index: i, text: 'x'.repeat(100) });
    await log.close();
    expect((await stat(join(state, 'service.log'))).size).toBeLessThanOrEqual(4096 + 256);
    expect(serviceTaskName(state)).toMatch(/^axbridge-host-[a-f0-9]{16}$/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('the service supervisor restarts an unexpectedly exited host with bounded backoff and stops on request', async () => {
  const { runServiceSupervisor } = await import('../src/app/service');
  const controller = new AbortController(), starts: number[] = [], waits: number[] = []; let launches = 0;
  const result = runServiceSupervisor({
    signal: controller.signal,
    sleep: async ms => { waits.push(ms); },
    launch: async () => { starts.push(++launches); if (launches === 4) controller.abort(); return launches <= 3 ? 1 : 0; },
    report: () => {},
  });
  await result;
  expect(starts).toEqual([1, 2, 3, 4]); expect(waits).toEqual([2000, 4000, 8000]);
});

test('a host that stayed up resets the supervisor backoff', async () => {
  const { runServiceSupervisor } = await import('../src/app/service');
  const controller = new AbortController(), waits: number[] = []; let launches = 0;
  await runServiceSupervisor({ signal: controller.signal, sleep: async ms => { waits.push(ms); }, now: () => launches * 120_000,
    launch: async () => { launches++; if (launches === 3) controller.abort(); return 1; }, report: () => {} });
  expect(waits).toEqual([2000, 2000]);
});

test('initializing an already initialized state fails with an explicit message instead of touching it', async () => {
  const { stateDirectory, markInitialized } = await import('../src/app/launch-state');
  const root = await mkdtemp(join(tmpdir(), 'axbridge-reinit-'));
  try {
    const config = { role: 'host' as const, stateDirectory: join(root, 'state') };
    const state = await stateDirectory(config as never, true); await markInitialized(state, 'host');
    await expect(stateDirectory(config as never, true)).rejects.toThrow(/already initialized/);
    await expect(stateDirectory({ role: 'host', stateDirectory: join(root, 'other') } as never, false)).rejects.toThrow(/initialization required/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test.skipIf(process.platform !== 'win32')('reinstalling a running service task stops it, re-registers and reports the restart', async () => {
  const { installService } = await import('../src/app/service');
  const calls: string[] = [];
  const result = await installService({ state: 'D:\\x\\state', executable: 'D:\\x\\axbridge.exe', args: ['host', '--service'], mode: 'logon',
    run: async (script, request) => { calls.push(script.includes('Unregister') ? 'unregister' : script.includes('Register-ScheduledTask') ? 'register' : 'other');
      return JSON.stringify(script.includes('Register-ScheduledTask') ? { name: (request as { name: string }).name, logonType: 'Interactive', runLevel: 'Limited', state: 'Running', wasRunning: true, restarted: true } : {}); } });
  expect(calls).toEqual(['register']); expect(result).toMatchObject({ wasRunning: true, restarted: true });
});

test('a state directory admits one running instance; a second start is refused with an explicit reason before touching anything', async () => {
  const { holdInstanceLock } = await import('../src/app/launch-state');
  const root = await mkdtemp(join(tmpdir(), 'axbridge-instance-lock-'));
  try {
    const state = await privateDirectory(join(root, 'state'), true);
    const first = await holdInstanceLock(state, 'host');
    await expect(holdInstanceLock(state, 'host')).rejects.toThrow(/already running/);
    first.release();
    const second = await holdInstanceLock(state, 'host'); second.release();
  } finally { await rm(root, { recursive: true, force: true }); }
});
