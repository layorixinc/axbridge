import { parseCommandLine } from './cli';
import { readLaunchConfig } from './config/launch';
import { readSecrets, shutdownInput } from './cli/input';
import { status } from './app/launch-state';

export async function run(args: string[]) {
  if (args.length === 1 && args[0] === '--help') {
    process.stdout.write('axbridge development CLI (Bun, Windows)\n' +
      '  host|connector --config <private-json-path> [--init] [--secrets-stdin]\n' +
      'Secrets: hidden terminal input or one bounded JSON line on explicitly selected stdin.\n' +
      'Host --init initializes only; connector --init enrolls and connects.\n' +
      'Normal launch opens initialized state. Enter q or use Ctrl+C to stop.\n');
    return;
  }
  if (process.platform !== 'win32') throw new Error('Launcher forced-parent cleanup requires supported Windows runtime');
  const command = parseCommandLine(args), config = await readLaunchConfig(command.configPath);
  if (config.role !== command.role) throw new Error('Configuration role mismatch');
  const secrets = await readSecrets(command, config.role === 'connector' ? config.localEndpoint : undefined);
  const controller = new AbortController(), dispose = shutdownInput(controller);
  try {
    status('starting', { role: config.role });
    if (config.role === 'host') { const { launchHost } = await import('./app/launch-host'); await launchHost(config, secrets, command.init, controller.signal); }
    else { const { launchConnector } = await import('./app/launch-connector'); await launchConnector(config, secrets, command.init, controller.signal); }
  } finally { dispose(); }
}
if (import.meta.main) {
  try { await run(process.argv.slice(2)); process.exit(0); }
  catch { status('failed', { code: 'launch_failed' }); process.exit(1); }
}
