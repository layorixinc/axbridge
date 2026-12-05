import { parseCommandLine } from './cli';
import { readLaunchConfig } from './config/launch';
import { readSecrets, shutdownInput } from './cli/input';
import { status, launchOutcome } from './app/launch-state';
import { embeddedRelease } from './runtime/embedded-release';
import { readConsoleSecret } from './cli/windows-input';

async function run(args: string[]) {
  if (args.length === 1 && args[0] === '--licenses') {
    if (!embeddedRelease) throw new Error('License bundle is available in the standalone artifact');
    await new Promise<void>((resolve, reject) => process.stdout.write(embeddedRelease!.notices + '\n', error => error ? reject(error) : resolve()));
    return;
  }
  if (args.length === 1 && args[0] === '--version') {
    process.stdout.write(embeddedRelease ? `axbridge ${embeddedRelease.version} (Windows x64; Bun ${embeddedRelease.bunVersion}; frp ${embeddedRelease.frpVersion})\n`
      : `axbridge development (Bun ${Bun.version})\n`); return;
  }
  if (args.length === 1 && args[0] === '--help') {
    process.stdout.write((embeddedRelease ? 'axbridge standalone CLI (Windows x64)\n' : 'axbridge development CLI (Bun, Windows)\n') +
      '  setup [--directory <private-path>] [--no-open] (default when no arguments; profiles under ~/.axbridge/setup)\n' +
      '  host|connector [--config <private-json-path>] [--init] [--secrets-stdin] (default ~/.axbridge/host.json or connector.json)\n' +
      '  host [--config <path>] --protect-unlock | --install-service logon|startup | --uninstall-service | --service\n' +
      '~ is the user profile directory (%USERPROFILE% on Windows).\n' +
      'Secrets: hidden terminal input or one bounded JSON line on explicitly selected stdin.\n' +
      'Host --init initializes only (if ~/.axbridge/host.json is missing it asks for the public origin, bridge names and owner email and writes it); connector --init enrolls and connects.\n' +
      '--protect-unlock stores the vault passphrase machine-bound (DPAPI) for --service; --install-service logon|startup registers a Scheduled Task running the supervised --service (startup/S4U needs an elevated console).\n' +
      'Normal launch opens initialized state. Enter q or use Ctrl+C to stop.\n');
    if (embeddedRelease) process.stdout.write('  --version | --licenses\nNative engines and vault worker are embedded. Omit asset from configuration.\n');
    return;
  }
  if (process.platform !== 'win32') throw new Error('Launcher forced-parent cleanup requires supported Windows runtime');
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
