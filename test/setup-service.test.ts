import { afterEach, expect, test } from 'bun:test';
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseSetupCommand } from '../src/setup/launch';
import { runProfileServices, setupServiceTaskName } from '../src/setup/service';

const cleanup: Array<() => Promise<void> | void> = [];
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close(); });

test('setup service commands are explicit, exclusive and never take secrets from arguments', () => {
  expect(parseSetupCommand(['setup', '--protect-unlock', '--profile', 'axcanvas'])).toMatchObject({ mode: 'protect-unlock', profile: 'axcanvas' });
  expect(parseSetupCommand(['setup', '--unprotect-unlock', '--profile', 'axcanvas'])).toMatchObject({ mode: 'unprotect-unlock', profile: 'axcanvas' });
  expect(parseSetupCommand(['setup', '--install-service', 'logon'])).toMatchObject({ mode: 'install-service', install: 'logon' });
  expect(parseSetupCommand(['setup', '--install-service', 'startup', '--directory', 'D:/private'])).toMatchObject({ mode: 'install-service', install: 'startup', directory: 'D:/private' });
  expect(parseSetupCommand(['setup', '--uninstall-service'])).toMatchObject({ mode: 'uninstall-service' });
  expect(parseSetupCommand(['setup', '--service'])).toMatchObject({ mode: 'service' });
  expect(parseSetupCommand(['setup', '--service-child'])).toMatchObject({ mode: 'service-child' });
  expect(parseSetupCommand(['setup'])).toEqual({ openBrowser: true });
  for (const bad of [['setup', '--protect-unlock'], ['setup', '--install-service', 'always'], ['setup', '--service', '--uninstall-service'],
    ['setup', '--protect-unlock', '--profile', 'a', '--service'], ['setup', '--profile', 'a'], ['setup', '--service', '--no-open'],
    ['setup', '--protect-unlock', '--profile', 'a', '--passphrase', 'x']]) expect(() => parseSetupCommand(bad)).toThrow();
});

test('the setup service task name is per setup directory and distinct from the host task', async () => {
  const { serviceTaskName } = await import('../src/app/service');
  expect(setupServiceTaskName('D:/A/setup')).toMatch(/^axbridge-setup-[a-f0-9]{16}$/);
  expect(setupServiceTaskName('D:/A/setup')).toBe(setupServiceTaskName('d:/a/SETUP'));
  expect(setupServiceTaskName('D:/A/setup')).not.toBe(setupServiceTaskName('D:/B/setup'));
  expect(setupServiceTaskName('D:/A/setup').slice(-16)).not.toBe(serviceTaskName('D:/A/host-state').slice(-16));
});

function harness(script: Record<string, Array<'failed' | 'stopped' | 'locked'>>) {
  const events: Array<Record<string, unknown>> = [], sleeps: number[] = [], starts: string[] = [];
  const controller = new AbortController();
  let clock = 0;
  const runs = Object.fromEntries(Object.entries(script).map(([id, outcomes]) => [id, [...outcomes]]));
  const done = runProfileServices({
    profiles: Object.keys(script), signal: controller.signal, now: () => clock,
    report: (event, fields) => events.push({ event, ...fields }),
    sleep: async ms => { sleeps.push(ms); clock += ms; },
    async run(id) {
      starts.push(id);
      const next = runs[id]!.shift();
      if (next === undefined) { await new Promise<void>(resolve => controller.signal.addEventListener('abort', () => resolve(), { once: true })); return 'stopped'; }
      if (next === 'locked') throw Object.assign(new Error('unlock_failed'), { code: 'unlock_failed' });
      return next;
    },
  });
  return { done, events, sleeps, starts, controller };
}

test('each protected profile starts; a failed profile restarts with bounded backoff while others keep running; stop ends everything', async () => {
  const h = harness({ alpha: ['failed', 'failed', 'failed'], beta: [] });
  await new Promise(resolve => setTimeout(resolve, 20));
  expect(h.starts.filter(id => id === 'beta')).toHaveLength(1);
  expect(h.starts.filter(id => id === 'alpha')).toHaveLength(4);
  expect(h.sleeps).toEqual([2000, 4000, 8000]);
  expect(h.events.filter(e => e.event === 'service_profile_restart_scheduled').map(e => e.profileId)).toEqual(['alpha', 'alpha', 'alpha']);
  h.controller.abort(); await h.done;
  expect(h.events.at(-1)).toMatchObject({ event: 'service_profiles_stopped' });
});

test('a profile that cannot be unlocked is reported and skipped without stopping the others', async () => {
  const h = harness({ broken: ['locked'], beta: [] });
  await new Promise(resolve => setTimeout(resolve, 20));
  expect(h.events).toContainEqual({ event: 'service_profile_unavailable', profileId: 'broken', code: 'unlock_failed' });
  expect(h.starts.filter(id => id === 'broken')).toHaveLength(1);
  expect(h.starts.filter(id => id === 'beta')).toHaveLength(1);
  h.controller.abort(); await h.done;
});

test.skipIf(process.platform !== 'win32')('protect-unlock stores machine-bound material only in the named profile, verified first, and the headless runner selects only protected profiles', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'axbridge-setup-service-')); cleanup.push(() => rm(temp, { recursive: true, force: true }));
  const root = join(temp, 'setup'); // created private by the repository, like the real setup directory
  const { openSetupRepository } = await import('../src/setup/repository');
  const { protectProfile, unprotectProfile, protectedProfiles } = await import('../src/setup/service');
  const repository = await openSetupRepository({ directory: root });
  const policy = { version: 1 as const, mode: 'http' as const, endpoint: 'http://127.0.0.1:9/api', allowWrites: false, tools: [{ name: 'read', description: 'Read', access: 'read' as const, enabled: true,
    inputSchema: { type: 'object' as const, properties: {}, additionalProperties: false }, mapping: { kind: 'http' as const, method: 'GET' as const, path: '/r', pathParams: {}, query: {}, body: {} } }] };
  const make = async (name: string, passphrase: string) => { const h = await repository.create({ displayName: name, hostOrigin: 'https://agxbridge.ai', tunnelOrigin: 'https://connect.agxbridge.ai', endpoint: policy.endpoint }, passphrase, policy); await h.close(); return h.metadata.id; };
  const alpha = await make('alpha', 'synthetic-alpha-passphrase'), beta = await make('beta', 'synthetic-beta-passphrase');
  await repository.close();
  await expect(protectProfile({ directory: root, profile: 'alpha', passphrase: 'wrong-passphrase' })).rejects.toThrow();
  expect(await protectedProfiles(root)).toEqual([]);
  await protectProfile({ directory: root, profile: 'alpha', passphrase: 'synthetic-alpha-passphrase' });
  expect(await protectedProfiles(root)).toEqual([alpha]);
  const files = await readdir(join(root, 'profiles', alpha));
  expect(files).toContain('service-unlock.dpapi');
  expect((await readdir(join(root, 'profiles', beta)))).not.toContain('service-unlock.dpapi');
  expect((await readFile(join(root, 'profiles', alpha, 'service-unlock.dpapi'))).includes(Buffer.from('synthetic-alpha-passphrase'))).toBe(false);
  await expect(protectProfile({ directory: root, profile: 'missing', passphrase: 'x' })).rejects.toThrow(/profile_not_found/);
  await unprotectProfile({ directory: root, profile: alpha });
  expect(await protectedProfiles(root)).toEqual([]);
}, 60_000);
