import { parseArgs } from 'node:util';

export interface Command {
  readonly role: 'host' | 'connector';
  readonly configPath: string;
  readonly init: boolean;
  readonly secretsStdin: boolean;
}

/** Secrets are accepted only by the input channel, never as command-line values. */
export function parseCommandLine(args: string[]): Command {
  const { values, positionals } = parseArgs({
    args, strict: true, allowPositionals: true,
    options: { config: { type: 'string', short: 'c' }, init: { type: 'boolean' }, 'secrets-stdin': { type: 'boolean' } },
  });
  const role = positionals[0];
  if (positionals.length !== 1 || (role !== 'host' && role !== 'connector') || !values.config?.trim()) {
    throw new Error('Expected host|connector --config <path> [--init] [--secrets-stdin]');
  }
  return { role, configPath: values.config, init: values.init ?? false, secretsStdin: values['secrets-stdin'] ?? false };
}
