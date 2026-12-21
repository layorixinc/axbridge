import { parseArgs } from 'node:util';
import { join, resolve } from 'node:path';
import { unlink } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { createSetupBackend } from './backend';
import { startSetupServer } from './server';
import { readLaunchConfig, type ConnectorLaunchConfig } from '../config/launch';
import { launchAssets } from '../app/launch-state';
import { privateDirectory, writePrivate } from '../secrets/vault-files';
import { shutdownInput } from '../cli/input';
import { defaultSetupDirectory } from '../config/home';
import { ensureNativeRelease } from '../runtime/native-release';
import { consentToNativeDownload } from '../cli/native-consent';
import type { SetupServiceMode } from './service';
const USAGE = 'Expected setup [--directory <private-path>] [--config <source-asset-config>] [--no-open] | setup [--directory <path>] --protect-unlock|--unprotect-unlock --profile <name> | --install-service logon|startup | --uninstall-service | --service';
/** Service modes are exclusive and take no secrets: a passphrase is only ever typed into the interactive console. */
export function parseSetupCommand(args: string[]): { openBrowser: boolean; directory?: string; config?: string } | { mode: SetupServiceMode; directory?: string; profile?: string; install?: 'logon' | 'startup' } {
 const { values, positionals } = parseArgs({ args, strict: true, allowPositionals: true,
  options: { directory: { type: 'string' }, config: { type: 'string' }, 'no-open': { type: 'boolean' }, profile: { type: 'string' },
   'protect-unlock': { type: 'boolean' }, 'unprotect-unlock': { type: 'boolean' }, 'install-service': { type: 'string' }, 'uninstall-service': { type: 'boolean' },
   service: { type: 'boolean' }, 'service-child': { type: 'boolean' } } });
 if (positionals.length > 1 || (positionals.length === 1 && positionals[0] !== 'setup')) throw new Error(USAGE);
 const modes = (['protect-unlock', 'unprotect-unlock', 'install-service', 'uninstall-service', 'service', 'service-child'] as const).filter(mode => values[mode] !== undefined && values[mode] !== false);
 if (modes.length > 1) throw new Error(USAGE);
 const mode = modes[0];
 if (!mode) {
  if (values.profile !== undefined) throw new Error(USAGE);
  return { openBrowser: !values['no-open'], ...(values.directory ? { directory: values.directory } : {}), ...(values.config ? { config: values.config } : {}) };
 }
 if (values['no-open'] || values.config !== undefined) throw new Error(USAGE);
 const needsProfile = mode === 'protect-unlock' || mode === 'unprotect-unlock';
 if (needsProfile !== (values.profile !== undefined) || (values.profile !== undefined && !values.profile.trim())) throw new Error(USAGE);
 const install = values['install-service'];
 if (mode === 'install-service' && install !== 'logon' && install !== 'startup') throw new Error('--install-service requires logon or startup');
 return { mode, ...(values.directory ? { directory: values.directory } : {}), ...(values.profile ? { profile: values.profile } : {}), ...(mode === 'install-service' ? { install: install as 'logon' | 'startup' } : {}) };
}
const escape = (value: string) => value.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;');
export async function launchSetup(args: string[]) {
 const parsed = parseSetupCommand(args);
 if ('mode' in parsed) { const { runSetupServiceCommand } = await import('./service'); await runSetupServiceCommand({ ...parsed, directory: resolve(parsed.directory ?? defaultSetupDirectory()) }); return; }
 const command = parsed;
 let template: ConnectorLaunchConfig | undefined;
 if (command.config) { const config = await readLaunchConfig(command.config); if (config.role !== 'connector') throw new Error('Source setup requires connector asset configuration'); template = config; }
 if (!template?.asset) await ensureNativeRelease({ consent: consentToNativeDownload, report: (event, fields) => process.stdout.write(JSON.stringify({ event, role: 'setup', ...fields }) + '\n') });
 const directory = resolve(command.directory ?? defaultSetupDirectory());
 try { await privateDirectory(directory, true); } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e; await privateDirectory(directory, false); }
 const controller = new AbortController(), dispose = shutdownInput(controller);
 const report = (event: string, fields: Record<string, string | number>) => process.stdout.write(JSON.stringify({ event, role: 'setup', ...fields }) + '\n');
 const backend = await createSetupBackend({ directory, signal: controller.signal, allowLoopbackHttp: template?.development, report,
  assets: stateDirectory => launchAssets({ role: 'connector', stateDirectory, ...(template?.asset ? { asset: template.asset } : {}) }) });
 let server: Awaited<ReturnType<typeof startSetupServer>> | undefined;
 const file = join(directory, 'open-setup-' + crypto.randomUUID() + '.html'); let timer: Timer | undefined;
 async function remove() { try { await unlink(file); } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e; } }
 try {
  server = await startSetupServer({ backend: backend.backend, signal: controller.signal, report });
  await writePrivate(file, new TextEncoder().encode('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Open axbridge setup</title><body><form method="post" action="' + escape(server.origin) + '/bootstrap"><input type="hidden" name="secret" value="' + escape(server.bootstrapSecret) + '"><button>Open private setup</button></form><script>document.querySelector("form").submit()</script></body></html>'));
  timer = setTimeout(() => { void remove().catch(() => controller.abort()); }, 60000); timer.unref();
  process.stdout.write(JSON.stringify({ event: 'setup_ready', origin: server.origin, launcherFile: file }) + '\n');
  if (command.openBrowser) {
   const opener = process.platform === 'win32' ? [join(process.env.SystemRoot ?? 'C:\\Windows', 'explorer.exe'), file] : process.platform === 'darwin' ? ['open', file] : ['xdg-open', file];
   const opened = await new Promise<boolean>(resolve => { const child = spawn(opener[0]!, opener.slice(1), { stdio: 'ignore', windowsHide: true }); child.once('spawn', () => resolve(true)); child.once('error', () => resolve(false)); });
   if (!opened) report('browser_open_unavailable', { launcherFile: file });
  }
  await new Promise<void>(resolve => { if (controller.signal.aborted) resolve(); else controller.signal.addEventListener('abort', () => resolve(), { once: true }); });
 } finally { controller.abort(); clearTimeout(timer); dispose(); await server?.close(); await backend.close(); await remove(); }
}
