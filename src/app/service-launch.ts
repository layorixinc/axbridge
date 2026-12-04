import { join } from 'node:path';
import { privateDirectory } from '../secrets/vault-files';
import { spawn } from 'node:child_process';
import type { Command } from '../cli';
import type { HostLaunchConfig } from '../config/launch';
import { readConsoleSecret } from '../cli/windows-input';
import { openVault } from '../secrets/vault';
import { stateDirectory, status } from './launch-state';
import { installService, openServiceLog, protectUnlock, readProtectedUnlock, runServiceSupervisor, uninstallService } from './service';
import { embeddedRelease } from '../runtime/embedded-release';

/** Service modes never read secrets from argv or stdin pipes: the interactive step is the only entry for a passphrase. */
export async function runHostServiceCommand(command: Command, config: HostLaunchConfig) {
  // Task registration/removal only needs the private state path; it must work while a supervised host is running.
  const state = command.installService || command.uninstallService || command.service ? await privateDirectory(config.stateDirectory, false) : await stateDirectory(config, false);
  if (command.protectUnlock) {
    if (!process.stdin.isTTY) throw new Error('Protecting unlock material requires the interactive console');
    const passphrase = await readConsoleSecret('Vault passphrase to protect for unattended start');
    const vault = await openVault({ directory: join(state, 'vault'), passphrase }); await vault.close(); // Verify before storing.
    await protectUnlock(state, passphrase);
    status('unlock_protected', { role: 'host', scope: 'dpapi-local-machine' }); return;
  }
  if (command.installService) {
    const executable = process.execPath, args = embeddedRelease ? ['host', '--config', command.configPath, '--service'] : [process.argv[1]!, 'host', '--config', command.configPath, '--service'];
    await readProtectedUnlock(state); // Refuse to register a task that cannot start.
    const result = await installService({ state, executable, args, mode: command.installService });
    status('service_installed', { role: 'host', name: result.name, mode: result.mode, logonType: result.logonType, runLevel: result.runLevel, state: result.state, wasRunning: String(result.wasRunning), restarted: String(result.restarted) }); return;
  }
  if (command.uninstallService) { const result = await uninstallService(state); status('service_uninstalled', { role: 'host', name: result.name, removed: String(result.removed) }); return; }
  if (command.service) {
    // Supervisor: Task Scheduler keeps this process; it keeps the host child alive with bounded backoff.
    const log = await openServiceLog(state), controller = new AbortController();
    const executable = process.execPath, childArgs = embeddedRelease ? ['host', '--config', command.configPath, '--service-child'] : [process.argv[1]!, 'host', '--config', command.configPath, '--service-child'];
    let child: ReturnType<typeof spawn> | undefined;
    const stop = () => { controller.abort(); child?.kill(); };
    process.on('SIGINT', stop); process.on('SIGTERM', stop);
    const emit = (event: string, fields: Record<string, string | number> = {}) => { status(event, fields); log.write(event, fields); };
    try {
      emit('service_supervisor_started', { role: 'host' });
      await runServiceSupervisor({ signal: controller.signal, report: emit,
        sleep: ms => new Promise<void>(resolve => { const timer = setTimeout(resolve, ms); controller.signal.addEventListener('abort', () => { clearTimeout(timer); resolve(); }, { once: true }); }),
        launch: () => new Promise<number>(resolve => {
          child = spawn(executable, childArgs, { stdio: ['ignore', 'inherit', 'inherit'], windowsHide: true });
          child.once('exit', code => { child = undefined; resolve(code ?? 1); });
          child.once('error', () => { child = undefined; resolve(1); });
        }) });
      emit('service_supervisor_stopped', { role: 'host' });
    } finally { process.off('SIGINT', stop); process.off('SIGTERM', stop); await log.close(); }
    return;
  }
  const log = await openServiceLog(state);
  const emit = (event: string, fields: Record<string, string | number> = {}) => { status(event, fields); log.write(event, fields); };
  const controller = new AbortController(), stop = () => controller.abort();
  process.on('SIGINT', stop); process.on('SIGTERM', stop);
  try {
    emit('service_starting', { role: 'host' });
    const passphrase = await readProtectedUnlock(state);
    const { launchHost } = await import('./launch-host');
    const original = process.stdout.write.bind(process.stdout);
    // Mirror the host's own status lines into the bounded private log without changing their shape.
    process.stdout.write = ((chunk: string | Uint8Array, ...rest: unknown[]) => { try { const text = typeof chunk === 'string' ? chunk : new TextDecoder().decode(chunk); for (const line of text.split('\n')) if (line.trim()) { const parsed = JSON.parse(line) as { event: string }; log.write(parsed.event, parsed as unknown as Record<string, string>); } } catch { /* non-status output is not logged */ } return (original as (...a: unknown[]) => boolean)(chunk, ...rest); }) as typeof process.stdout.write;
    await launchHost(config, { passphrase }, false, controller.signal);
    emit('service_stopped', { role: 'host' });
  } catch (error) {
    emit('service_failed', { role: 'host', code: error instanceof Error && /unlock|Protected/.test(error.message) ? 'unlock_unavailable' : 'host_failed' });
    throw error;
  } finally { process.off('SIGINT', stop); process.off('SIGTERM', stop); await log.close(); }
}
