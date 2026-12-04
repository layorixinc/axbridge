import { parseArgs } from 'node:util';
import { defaultConnectorConfig, defaultHostConfig } from './config/home';

export interface Command {
  readonly role: 'host' | 'connector';
  readonly configPath: string;
  readonly init: boolean;
  readonly secretsStdin: boolean;
  /** True when --config was omitted and the ~/.axbridge default applies (host --init may generate it interactively). */
  readonly defaultConfig: boolean;
  /** Host-only unattended modes; mutually exclusive with each other, --init and --secrets-stdin. */
  readonly service: boolean;
  /** Internal: one supervised host run launched by --service; exits non-zero on failure so the supervisor restarts it. */
  readonly serviceChild: boolean;
  readonly protectUnlock: boolean;
  /** logon: auto-start at the owner's logon, runs in the user session (no elevation). startup: AtStartup S4U task, runs without a logon; registration needs an elevated console. */
  readonly installService: 'logon' | 'startup' | null;
  readonly uninstallService: boolean;
}

/** Secrets are accepted only by the input channel, never as command-line values. */
export function parseCommandLine(args: string[]): Command {
  const { values, positionals } = parseArgs({
    args, strict: true, allowPositionals: true,
    options: { config: { type: 'string', short: 'c' }, init: { type: 'boolean' }, 'secrets-stdin': { type: 'boolean' },
      service: { type: 'boolean' }, 'service-child': { type: 'boolean' }, 'protect-unlock': { type: 'boolean' }, 'install-service': { type: 'string' }, 'uninstall-service': { type: 'boolean' } },
  });
  const role = positionals[0];
  if (positionals.length !== 1 || (role !== 'host' && role !== 'connector') || (values.config !== undefined && !values.config.trim())) {
    throw new Error('Expected host|connector [--config <path>] [--init] [--secrets-stdin] | host [--config <path>] --service|--protect-unlock|--install-service logon|startup|--uninstall-service');
  }
  const configPath = values.config ?? (role === 'host' ? defaultHostConfig() : defaultConnectorConfig());
  const install = values['install-service'];
  if (install !== undefined && install !== 'logon' && install !== 'startup') throw new Error('--install-service requires logon or startup');
  const modes = [values.service, values['service-child'], values['protect-unlock'], install !== undefined, values['uninstall-service']].filter(Boolean).length;
  if (modes > 1 || (modes === 1 && (role !== 'host' || values.init || values['secrets-stdin']))) throw new Error('Service modes are host-only and exclusive');
  return { role, configPath, defaultConfig: values.config === undefined, init: values.init ?? false, secretsStdin: values['secrets-stdin'] ?? false,
    service: values.service ?? false, serviceChild: values['service-child'] ?? false, protectUnlock: values['protect-unlock'] ?? false, installService: install ?? null, uninstallService: values['uninstall-service'] ?? false };
}
