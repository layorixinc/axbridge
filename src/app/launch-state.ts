import { dirname, join } from 'node:path';
import { readdir } from 'node:fs/promises';
import * as z from 'zod/v4';
import type { LaunchConfig } from '../config/launch';
import { createNativeAssets } from '../runtime/assets';
import { privateDirectory, privatePaths, readPrivate, writePrivate } from '../secrets/vault-files';

export async function stateDirectory(config: LaunchConfig, initialize: boolean) {
  const state = await privateDirectory(config.stateDirectory, initialize);
  if (initialize) await privateDirectory(join(state, 'native-owned'), true);
  else {
    const marker = z.object({ version: z.literal(1), role: z.literal(config.role) }).strict();
    try { marker.parse(JSON.parse(new TextDecoder().decode(await readPrivate(join(state, 'initialized.json'), 1024)))); }
    catch { throw new Error('Explicit complete initialization required'); }
    const files = await readdir(await privateDirectory(join(state, 'native-owned'), false));
    if (files.some(name => /^(frps|frpc)-.*\.(json|jwt)$/.test(name))) throw new Error('Native cleanup pending; refusing to adopt stale artifacts');
    if (config.role === 'host') await privatePaths([join(state, 'host.sqlite'), join(state, 'credentials.sqlite')]);
  }
  return state;
}
export async function markInitialized(state: string, role: LaunchConfig['role']) {
  await writePrivate(join(state, 'initialized.json'), new TextEncoder().encode(JSON.stringify({ version: 1, role })));
}
export async function launchAssets(config: LaunchConfig) {
  for (const directory of new Set([dirname(config.asset.path), dirname(config.asset.noticesPath)])) await privateDirectory(directory, false);
  await privatePaths([config.asset.path, config.asset.noticesPath]);
  const bytes = await readPrivate(config.asset.path, 256 * 1024 * 1024), notices = new TextDecoder().decode(await readPrivate(config.asset.noticesPath, 65536));
  const assets = await createNativeAssets({ directory: join(config.stateDirectory, 'native-cache'), entries: [{
    engine: config.role === 'host' ? 'frps' : 'frpc', version: '0.72.0', sha256: config.asset.sha256, bytes, notices,
  }] });
  await assets.resolve(config.role === 'host' ? 'frps' : 'frpc');
  return assets;
}
export async function closeResources(resources: Array<() => unknown | Promise<unknown>>) {
  const errors: unknown[] = [];
  for (const close of resources.reverse()) { try { await close(); } catch (error) { errors.push(error); } }
  if (errors.length) throw new AggregateError(errors, 'Owned resource cleanup failed');
}
export function status(event: string, fields: Record<string, string | number> = {}) { process.stdout.write(JSON.stringify({ event, ...fields }) + '\n'); }
