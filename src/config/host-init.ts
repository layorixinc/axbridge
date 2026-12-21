import { dirname, join } from 'node:path';
import { lstat } from 'node:fs/promises';
import * as z from 'zod/v4';
import { bridgeIdFromAppHost, isAppHostSuffix, isBridgeId } from '../bridge/model';
import { HostLaunchConfigSchema } from './launch';
import { privateDirectory, writePrivate } from '../secrets/vault-files';

export interface HostAnswers { publicOrigin: string; bridgeIds: string; ownerEmail: string; appHostSuffix?: string }
const originAnswer = z.string().trim().min(1, 'An origin is required').refine(value => { try { const url = new URL(value); return url.protocol === 'https:' && url.origin === value.replace(/\/$/, '') && !url.search && !url.hash; } catch { return false; } }, 'Use an HTTPS origin without a path, for example https://agxbridge.ai');
const bridgeAnswer = z.string().transform(value => value.split(/[\s,]+/).filter(Boolean)).pipe(z.array(z.string().refine(isBridgeId, 'Bridge names use lowercase letters, digits and hyphens')).min(1, 'At least one bridge name is required').max(128));
const emailAnswer = z.string().trim().pipe(z.email('Enter a valid email address').max(254));
const suffixAnswer = z.string().trim().toLowerCase().refine(value => value === '' || isAppHostSuffix(value), 'Enter a zone such as agxbridge.ai (no https://, no path) or leave it empty');
const answers = z.object({ publicOrigin: originAnswer, bridgeIds: bridgeAnswer, ownerEmail: emailAnswer, appHostSuffix: suffixAnswer.optional() }).strict();

/** Only the values a host cannot know are asked; the port pool covers ten bridges (three loopback ports each) and the first names are seeded. */
export function buildHostConfig(input: HostAnswers, home: string) {
  const parsed = answers.safeParse(input);
  if (!parsed.success) throw new Error('Invalid host configuration answers');
  const { publicOrigin, bridgeIds, ownerEmail, appHostSuffix } = parsed.data;
  if (appHostSuffix && bridgeIdFromAppHost(new URL(publicOrigin).host, appHostSuffix)) throw new Error('Invalid host configuration answers');
  const forwardPorts = Array.from({ length: Math.max(10, bridgeIds.length) * 3 }, (_, index) => 17001 + index);
  return HostLaunchConfigSchema.parse({ role: 'host', stateDirectory: join(home, 'host-state'), development: false,
    publicOrigin: publicOrigin.replace(/\/$/, ''), listenPort: 18080, controlPort: 17000, forwardPorts, ownerBridgeIds: bridgeIds, maxBridges: 32,
    identity: { ownerEmail: ownerEmail.toLowerCase(), connectorTtlSeconds: 600, agentTtlSeconds: 600, connectorGrantDays: 90 }, ...(appHostSuffix ? { appHostSuffix } : {}),
    limits: { maxConcurrent: 16, maxBodyBytes: 1_048_576, maxDurationMs: 120_000 } });
}

export type EnsureOutcome = 'existing' | 'created' | 'missing';
/** Creates the default host.json interactively when it is absent. Explicit --config paths and non-interactive runs never generate files. */
export async function ensureHostConfig(options: { path: string; isDefault: boolean; interactive: boolean; ask(label: string): Promise<string> }): Promise<EnsureOutcome> {
  try { await lstat(options.path); return 'existing'; } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
  if (!options.isDefault || !options.interactive) return 'missing';
  const home = dirname(options.path);
  try { await privateDirectory(home, true); } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; await privateDirectory(home, false); }
  // Each answer is checked as soon as it is given; a bad one is re-asked with the reason, bounded to avoid an endless loop.
  const answer = async <T>(label: string, schema: z.ZodType<T, string>): Promise<T> => {
    let prompt = label;
    for (let attempt = 0; attempt < 5; attempt++) {
      const parsed = schema.safeParse(await options.ask(prompt));
      if (parsed.success) return parsed.data;
      prompt = `${parsed.error.issues[0]?.message ?? 'Invalid value'}. ${label} (again)`;
    }
    throw new Error('Too many invalid answers; nothing was written');
  };
  const publicOrigin = await answer('Public HTTPS origin (for example https://agxbridge.ai)', originAnswer);
  const bridgeIds = await answer('Bridge names, comma separated (for example canvas)', bridgeAnswer);
  const ownerEmail = await answer('Owner sign-in email', emailAnswer);
  const appHostSuffix = await answer('App UI zone: <bridge>.<zone> serves each app\'s own web UI (for example agxbridge.ai; Enter to skip)', suffixAnswer);
  const config = buildHostConfig({ publicOrigin, bridgeIds: bridgeIds.join(','), ownerEmail, ...(appHostSuffix ? { appHostSuffix } : {}) }, home);
  await writePrivate(options.path, new TextEncoder().encode(JSON.stringify(config, null, 2) + '\n'));
  return 'created';
}
