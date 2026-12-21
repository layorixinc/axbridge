#!/usr/bin/env bun
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseCommandLine } from './cli';
import { readLaunchConfig } from './config/launch';
import { readSecrets, shutdownInput } from './cli/input';
import { status, launchOutcome } from './app/launch-state';
import { ensureNativeRelease, FRP_VERSION, readInstalledNativeRelease } from './runtime/native-release';
import { consentToNativeDownload } from './cli/native-consent';
import { readConsoleSecret } from './cli/console-input';

// Every file this process creates (SQLite databases and their journals, caches, launchers) must be owner-only; vault checks refuse group/world bits.
if (process.platform !== 'win32') process.umask(0o077);
const packageRoot = () => fileURLToPath(new URL('../', import.meta.url));
async function packageVersion(): Promise<string> { try { return String(JSON.parse(await readFile(join(packageRoot(), 'package.json'), 'utf8')).version); } catch { return 'unknown'; } }

async function run(args: string[]) {
  if (args.length === 1 && args[0] === '--licenses') {
    const { collectProductionNotices } = await import('./runtime/notices');
    const installed = await readInstalledNativeRelease();
    const text = (installed ? installed.notices + '\n\n' : `frp ${FRP_VERSION} is not installed yet; its LICENSE is recorded on download.\n\n`) + await collectProductionNotices(packageRoot());
    await new Promise<void>((resolve, reject) => process.stdout.write(text + '\n', error => error ? reject(error) : resolve()));
    return;
  }
  if (args.length === 1 && args[0] === '--version') {
    process.stdout.write(`axbridge ${await packageVersion()} (Bun ${Bun.version}; frp ${FRP_VERSION}; ${process.platform}-${process.arch})\n`); return;
  }
  if (args.length === 1 && args[0] === '--help') {
    process.stdout.write('axbridge CLI (bunx @layorixinc/axbridge; Windows, Linux, macOS)\n' +
      '  setup [--directory <private-path>] [--no-open] (default when no arguments; profiles under ~/.axbridge/setup)\n' +
      '  setup [--directory <private-path>] --protect-unlock|--unprotect-unlock --profile <name> | --install-service logon|startup | --uninstall-service (Windows connector service)\n' +
      '  host|connector [--config <private-json-path>] [--init] [--secrets-stdin] (default ~/.axbridge/host.json or connector.json)\n' +
      '  host [--config <path>] --protect-unlock | --install-service logon|startup | --uninstall-service | --service\n' +
      '  --version | --licenses\n' +
      '~ is the user profile directory (%USERPROFILE% on Windows, $HOME elsewhere). frp is downloaded once with consent into ~/.axbridge/native.\n' +
      'Secrets: hidden terminal input or one bounded JSON line on explicitly selected stdin.\n' +
      'Host --init initializes only (if ~/.axbridge/host.json is missing it asks for the public origin, bridge names and owner email and writes it); connector --init enrolls and connects.\n' +
      '--protect-unlock stores the vault passphrase machine-bound (DPAPI) for --service; --install-service logon|startup registers a Scheduled Task running the supervised --service (startup/S4U needs an elevated console). Service modes are Windows-only.\n' +
      'Normal launch opens initialized state. Enter q or use Ctrl+C to stop.\n');
    return;
  }
  if (args.length === 0 || args[0] === 'setup') { const { launchSetup } = await import('./setup/launch'); await launchSetup(args); return; }
  const command = parseCommandLine(args);
  if (command.role === 'host' && command.init && !command.secretsStdin) {
    const { ensureHostConfig } = await import('./config/host-init');
    const outcome = await ensureHostConfig({ path: command.configPath, isDefault: command.defaultConfig, interactive: Boolean(process.stdin.isTTY),
      ask: label => readConsoleSecret(label, undefined, true) });
    if (outcome === 'created') status('configuration_created', { role: 'host', path: command.configPath });
  }
  const config = await readLaunchConfig(command.configPath);
  if (config.role !== command.role) throw new Error('Configuration role mismatch');
  if (config.role === 'host' && (command.service || command.serviceChild || command.protectUnlock || command.installService || command.uninstallService)) {
    const { runHostServiceCommand } = await import('./app/service-launch');
    await runHostServiceCommand(command, config); return;
  }
  if (!config.asset) await ensureNativeRelease({ consent: consentToNativeDownload, report: status });
  const secrets = await readSecrets(command, config.role === 'connector' ? config.localEndpoint : undefined);
  // Host --init is a finite operation: no stop prompt. Connector --init enrolls and then keeps serving, so it keeps the prompt.
  const finite = config.role === 'host' && command.init;
  const controller = new AbortController(), dispose = finite ? () => {} : shutdownInput(controller);
  try {
    status('starting', { role: config.role });
    if (config.role === 'host') { const { launchHost } = await import('./app/launch-host'); await launchHost(config, secrets, command.init, controller.signal); }
    else { const { launchConnector } = await import('./app/launch-connector'); await launchConnector(config, secrets, command.init, controller.signal); }
    if (finite) status('next', { role: 'host', hint: 'Initialization complete. Start serving with: host (terminal) or host --protect-unlock then host --install-service logon (unattended)' });
  } catch (error) {
    const outcome = launchOutcome(error, controller.signal);
    if (outcome.code !== 0) throw error;
    status('stopped_by_request', { role: config.role });
  } finally { dispose(); }
}
try { await run(process.argv.slice(2)); process.exit(0); }
catch (error) { status('failed', { code: 'launch_failed', reason: error instanceof Error ? error.message.slice(0, 200) : 'unknown' }); process.exit(1); }
