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
export function parseSetupCommand(args: string[]) {
 const { values, positionals } = parseArgs({ args, strict: true, allowPositionals: true,
  options: { directory: { type: 'string' }, config: { type: 'string' }, 'no-open': { type: 'boolean' } } });
 if (positionals.length > 1 || (positionals.length === 1 && positionals[0] !== 'setup')) throw new Error('Expected setup [--directory <private-path>] [--config <source-asset-config>] [--no-open]');
 return { openBrowser: !values['no-open'], ...(values.directory ? { directory: values.directory } : {}), ...(values.config ? { config: values.config } : {}) };
}
const escape = (value: string) => value.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;');
export async function launchSetup(args: string[]) {
 const command = parseSetupCommand(args);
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
