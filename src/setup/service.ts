import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readdir, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { installService, openServiceLog, protectUnlock, readProtectedUnlock, runServiceSupervisor, uninstallService } from '../app/service';
import { readConsoleSecret } from '../cli/console-input';
import { launchAssets } from '../app/launch-state';
import { ensureNativeRelease } from '../runtime/native-release';
import { privateDirectory } from '../secrets/vault-files';
import { createSetupBackend } from './backend';
import { SetupError } from './contracts';
import { openSetupRepository } from './repository';

const UNLOCK_FILE = 'service-unlock.dpapi', ENTROPY_FILE = 'service-unlock.entropy';
export type SetupServiceMode = 'protect-unlock' | 'unprotect-unlock' | 'install-service' | 'uninstall-service' | 'service' | 'service-child';
export interface SetupServiceCommand { mode: SetupServiceMode; directory: string; profile?: string; install?: 'logon' | 'startup' }

export function setupServiceTaskName(directory: string) { return 'axbridge-setup-' + createHash('sha256').update(directory.toLowerCase()).digest('hex').slice(0, 16); }

/** Profiles whose unlock material is stored for unattended start (newest layout: one profile directory each). */
export async function protectedProfiles(directory: string): Promise<string[]> {
  const root = join(directory, 'profiles'), result: string[] = [];
  let entries: string[]; try { entries = await readdir(root); } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return []; throw e; }
  for (const id of entries.sort()) if ((await readdir(join(root, id))).includes(UNLOCK_FILE)) result.push(id);
  return result;
}

/** Resolves an id or a unique display name while holding the setup lock (so the wizard and the service cannot both own it). */
async function resolveProfile(directory: string, profile: string) {
  const repository = await openSetupRepository({ directory });
  try {
    const entries = (await repository.list()).filter(entry => entry.id === profile || entry.metadata?.displayName === profile);
    if (!entries.length) throw new SetupError(404, 'profile_not_found');
    if (entries.length > 1) throw new SetupError(409, 'profile_name_ambiguous_use_id');
    return { repository, id: entries[0]!.id };
  } catch (e) { await repository.close(); throw e; }
}

/** Verifies the passphrase by opening the profile, then stores it machine-bound (DPAPI LocalMachine) in that profile's own directory. */
export async function protectProfile(input: { directory: string; profile: string; passphrase: string }) {
  const { repository, id } = await resolveProfile(input.directory, input.profile);
  try { const handle = await repository.open(id, input.passphrase); await handle.close(); } finally { await repository.close(); }
  await protectUnlock(join(input.directory, 'profiles', id), input.passphrase);
  return id;
}
export async function unprotectProfile(input: { directory: string; profile: string }) {
  const { repository, id } = await resolveProfile(input.directory, input.profile);
  try {
    for (const name of [UNLOCK_FILE, ENTROPY_FILE]) { try { await unlink(join(input.directory, 'profiles', id, name)); } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e; } }
  } finally { await repository.close(); }
  return id;
}

/** Keeps each profile running: a run that ends while the service is up is restarted after 2/4/8/16/30 s (reset after a minute of uptime);
 *  a profile that cannot be started (for example it no longer unlocks) is reported and left alone; the others are independent. */
export async function runProfileServices(options: { profiles: readonly string[]; signal: AbortSignal; run(id: string): Promise<'failed' | 'stopped'>;
  sleep(ms: number): Promise<void>; report(event: string, fields: Record<string, string | number>): void; now?(): number }) {
  const delays = [2000, 4000, 8000, 16000, 30000] as const, now = options.now ?? (() => Date.now());
  await Promise.all(options.profiles.map(async id => {
    let attempt = 0;
    while (!options.signal.aborted) {
      const started = now();
      try { await options.run(id); }
      catch (error) {
        const code = error && typeof error === 'object' && 'code' in error && typeof error.code === 'string' && /^[a-z0-9_]{1,80}$/.test(error.code) ? error.code : 'profile_unavailable';
        options.report('service_profile_unavailable', { profileId: id, code }); return;
      }
      if (options.signal.aborted) return;
      if (now() - started >= 60_000) attempt = 0;
      const delay = delays[Math.min(attempt, delays.length - 1)]!; attempt++;
      options.report('service_profile_restart_scheduled', { profileId: id, delayMs: delay });
      await options.sleep(delay);
    }
  }));
  options.report('service_profiles_stopped', {});
}

const status = (event: string, fields: Record<string, string | number> = {}) => process.stdout.write(JSON.stringify({ event, role: 'setup', ...fields }) + '\n');

/** Service modes never read secrets from argv or stdin pipes; the passphrase comes only from the interactive console. Windows only. */
export async function runSetupServiceCommand(command: SetupServiceCommand) {
  if (process.platform !== 'win32') throw new Error('Connector service mode (Task Scheduler + DPAPI) is Windows-only; run setup in the foreground on this platform');
  const directory = await privateDirectory(command.directory, false), name = setupServiceTaskName(directory);
  if (command.mode === 'protect-unlock') {
    if (!process.stdin.isTTY) throw new Error('Protecting unlock material requires the interactive console');
    const passphrase = await readConsoleSecret(`Passphrase of profile "${command.profile}" to protect for unattended start`);
    const id = await protectProfile({ directory, profile: command.profile!, passphrase });
    status('profile_unlock_protected', { profileId: id, scope: 'dpapi-local-machine' }); return;
  }
  if (command.mode === 'unprotect-unlock') { const id = await unprotectProfile({ directory, profile: command.profile! }); status('profile_unlock_removed', { profileId: id }); return; }
  if (command.mode === 'install-service') {
    const profiles = await protectedProfiles(directory);
    if (!profiles.length) throw new Error('No profile has protected unlock material; run setup --protect-unlock --profile <name> first');
    const result = await installService({ state: directory, name, executable: process.execPath, args: [process.argv[1]!, 'setup', '--directory', directory, '--service'], mode: command.install! });
    status('service_installed', { name: result.name, mode: result.mode, profiles: profiles.length, state: result.state, restarted: String(result.restarted) }); return;
  }
  if (command.mode === 'uninstall-service') { const result = await uninstallService(directory, name); status('service_uninstalled', { name: result.name, removed: String(result.removed) }); return; }
  const log = await openServiceLog(directory), controller = new AbortController();
  const emit = (event: string, fields: Record<string, string | number> = {}) => { status(event, fields); log.write(event, fields); };
  const sleep = (ms: number) => new Promise<void>(resolve => { const timer = setTimeout(resolve, ms); controller.signal.addEventListener('abort', () => { clearTimeout(timer); resolve(); }, { once: true }); });
  let child: ReturnType<typeof spawn> | undefined;
  const stop = () => { controller.abort(); child?.kill(); };
  process.on('SIGINT', stop); process.on('SIGTERM', stop);
  try {
    if (command.mode === 'service') {
      // Supervisor: Task Scheduler keeps this process; it keeps the headless child alive with bounded backoff.
      emit('service_supervisor_started', {});
      await runServiceSupervisor({ signal: controller.signal, report: emit, sleep, launch: () => new Promise<number>(resolve => {
        child = spawn(process.execPath, [process.argv[1]!, 'setup', '--directory', directory, '--service-child'], { stdio: ['ignore', 'inherit', 'inherit'], windowsHide: true });
        child.once('exit', code => { child = undefined; resolve(code ?? 1); });
        child.once('error', () => { child = undefined; resolve(1); });
      }) });
      emit('service_supervisor_stopped', {}); return;
    }
    // Child: headless setup (no browser server, no bootstrap) running only profiles with protected unlock material.
    const profiles = await protectedProfiles(directory);
    if (!profiles.length) { emit('service_failed', { code: 'no_protected_profiles' }); process.exitCode = 2; return; }
    await ensureNativeRelease({ consent: async () => false, report: (event, fields) => emit(event, fields as Record<string, string | number>) });
    const ended = new Map<string, () => void>();
    const backend = await createSetupBackend({ directory, signal: controller.signal, assets: state => launchAssets({ role: 'connector', stateDirectory: state }),
      report: (event, fields) => { emit(event, fields); const id = typeof fields.profileId === 'string' ? fields.profileId : ''; if ((event === 'profile_failed' || event === 'profile_stopped') && ended.has(id)) ended.get(id)!(); } });
    const unlocked = new Set<string>();
    try {
      emit('service_starting', { profiles: profiles.length });
      await runProfileServices({ profiles, signal: controller.signal, sleep, report: emit, async run(id) {
        if (!unlocked.has(id)) { await backend.backend.unlock({ id, passphrase: await readProtectedUnlock(join(directory, 'profiles', id)) }, controller.signal); unlocked.add(id); }
        const finished = new Promise<'failed'>(resolve => ended.set(id, () => resolve('failed')));
        try {
          await backend.backend.start({ id }, controller.signal);
          return await Promise.race([finished, new Promise<'stopped'>(resolve => controller.signal.addEventListener('abort', () => resolve('stopped'), { once: true }))]);
        } finally { ended.delete(id); }
      } });
    } finally { await backend.close(); }
    emit('service_stopped', {});
  } finally { process.off('SIGINT', stop); process.off('SIGTERM', stop); await log.close(); }
}
