import { dirname, join } from 'node:path';
import { lstat } from 'node:fs/promises';
import * as z from 'zod/v4';
import { isBridgeId } from '../bridge/model';
import { HostLaunchConfigSchema } from './launch';
import { privateDirectory, writePrivate } from '../secrets/vault-files';

export interface HostAnswers { publicOrigin: string; bridgeIds: string; ownerEmail: string }
const answers = z.object({
  publicOrigin: z.string().trim().url().refine(value => { const url = new URL(value); return url.protocol === 'https:' && url.origin === value.replace(/\/$/, '') && !url.search && !url.hash; }, 'HTTPS origin without path'),
  bridgeIds: z.string().transform(value => value.split(/[\s,]+/).filter(Boolean)).pipe(z.array(z.string().refine(isBridgeId)).min(1).max(128)),
  ownerEmail: z.email().max(254),
}).strict();

/** Only the values a host cannot know are asked; ports match the documented Cloudflare routes and leave three forward ports per bridge. */
export function buildHostConfig(input: HostAnswers, home: string) {
  const parsed = answers.safeParse(input);
  if (!parsed.success) throw new Error('Invalid host configuration answers');
  const { publicOrigin, bridgeIds, ownerEmail } = parsed.data;
  const forwardPorts = Array.from({ length: bridgeIds.length * 3 }, (_, index) => 17001 + index);
  return HostLaunchConfigSchema.parse({ role: 'host', stateDirectory: join(home, 'host-state'), development: false,
    publicOrigin: publicOrigin.replace(/\/$/, ''), listenPort: 18080, controlPort: 17000, forwardPorts, ownerBridgeIds: bridgeIds,
    identity: { ownerEmail: ownerEmail.toLowerCase(), connectorTtlSeconds: 600, agentTtlSeconds: 600 },
    limits: { maxConcurrent: 16, maxBodyBytes: 1_048_576, maxDurationMs: 120_000 } });
}

export type EnsureOutcome = 'existing' | 'created' | 'missing';
/** Creates the default host.json interactively when it is absent. Explicit --config paths and non-interactive runs never generate files. */
export async function ensureHostConfig(options: { path: string; isDefault: boolean; interactive: boolean; ask(label: string): Promise<string> }): Promise<EnsureOutcome> {
  try { await lstat(options.path); return 'existing'; } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
  if (!options.isDefault || !options.interactive) return 'missing';
  const home = dirname(options.path);
  try { await privateDirectory(home, true); } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; await privateDirectory(home, false); }
  const config = buildHostConfig({
    publicOrigin: await options.ask('Public HTTPS origin (for example https://axbridge.axsdk.ai)'),
    bridgeIds: await options.ask('Bridge names, comma separated (for example canvas)'),
    ownerEmail: await options.ask('Owner sign-in email'),
  }, home);
  await writePrivate(options.path, new TextEncoder().encode(JSON.stringify(config, null, 2) + '\n'));
  return 'created';
}
