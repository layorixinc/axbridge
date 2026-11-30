import { parseArgs } from 'node:util';

export interface Command {
  readonly role: 'host' | 'connector';
  readonly configPath: string;
}

/** Argument contract only. Executable dispatch waits for concrete identity/native providers. */
export function parseCommandLine(args: string[]): Command {
  const { values, positionals } = parseArgs({
    args, strict: true, allowPositionals: true,
    options: { config: { type: 'string', short: 'c' } },
  });
  const role = positionals[0];
  if (positionals.length !== 1 || (role !== 'host' && role !== 'connector') || !values.config?.trim()) {
    throw new Error('Expected host|connector --config <path>');
  }
  return { role, configPath: values.config };
}
