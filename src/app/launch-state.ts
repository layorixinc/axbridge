import { dirname, join } from 'node:path';
import { lstat, readdir } from 'node:fs/promises';
import * as z from 'zod/v4';
import type { LaunchConfig } from '../config/launch';
import { createNativeAssets, type NativeAssetEntry } from '../runtime/assets';
import { privateDirectory, privatePaths, readPrivate, writePrivate, privateSqliteSync } from '../secrets/vault-files';
import { FRP_VERSION, readInstalledNativeRelease } from '../runtime/native-release';

export async function stateDirectory(config: LaunchConfig, initialize: boolean) {
  if (initialize) {
    try { await lstat(join(config.stateDirectory, 'initialized.json')); throw new Error(`State already initialized at ${config.stateDirectory}; remove it deliberately to start over`); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
  } else {
    // Refuse a concurrent instance before any directory/ACL work; the lock stays held by the caller's resources.
    try { await lstat(config.stateDirectory); } catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') throw new Error(`Explicit complete initialization required: run ${config.role} --init first (state ${config.stateDirectory} is missing)`); throw error; }
  }
  let state: string;
  try { state = await privateDirectory(config.stateDirectory, initialize); }
  catch (error) { if (!initialize && (error as NodeJS.ErrnoException).code === 'ENOENT') throw new Error(`Explicit complete initialization required: run ${config.role} --init first (state ${config.stateDirectory} is missing)`); throw error; }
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
/** Engine source: an explicit protected `asset` override, otherwise the consent-installed pinned release under ~/.axbridge/native. */
export async function launchAssets(config: Pick<LaunchConfig, 'role' | 'stateDirectory' | 'asset'>) {
  const engine = config.role === 'host' ? 'frps' : 'frpc';
  let entry: NativeAssetEntry;
  if (config.asset) {
    const asset = config.asset;
    for (const directory of new Set([dirname(asset.path), dirname(asset.noticesPath)])) await privateDirectory(directory, false);
    await privatePaths([asset.path, asset.noticesPath]);
    entry = { engine, version: FRP_VERSION, sha256: asset.sha256, bytes: await readPrivate(asset.path, 256 * 1024 * 1024),
      notices: new TextDecoder().decode(await readPrivate(asset.noticesPath, 65536)) };
  } else {
    const installed = await readInstalledNativeRelease();
    if (!installed) throw new Error(`frp ${FRP_VERSION} is not installed; start host, connector or setup interactively once to download it with consent`);
    const native = installed.engines[engine];
    entry = { engine, version: installed.version, sha256: native.sha256, bytes: await readPrivate(native.path, 256 * 1024 * 1024), notices: installed.notices };
  }
  const assets = await createNativeAssets({ directory: join(config.stateDirectory, 'native-cache'), entries: [entry] });
  await assets.resolve(config.role === 'host' ? 'frps' : 'frpc');
  return assets;
}
export async function closeResources(resources: Array<() => unknown | Promise<unknown>>) {
  const errors: unknown[] = [];
  for (const close of resources.reverse()) { try { await close(); } catch (error) { errors.push(error); } }
  if (errors.length) throw new AggregateError(errors, 'Owned resource cleanup failed');
}
export function status(event: string, fields: Record<string, string | number> = {}) { process.stdout.write(JSON.stringify({ event, ...fields }) + '\n'); }

/** A stop the operator requested (q/Ctrl+C) that surfaces as an abort or "stopped" is a clean exit; anything else is a launch failure with a bounded reason. */
export function launchOutcome(error: unknown, requestedStop: AbortSignal): { code: 0 } | { code: 1; reason: string } {
  const message = error instanceof Error ? error.message : 'unknown';
  const abortLike = (error instanceof DOMException && error.name === 'AbortError') || /^(The operation was aborted\.?|stopped)$/i.test(message);
  if (requestedStop.aborted && abortLike) return { code: 0 };
  return { code: 1, reason: message.slice(0, 200) };
}

/** One running instance per state directory, held for the process lifetime. Taken before any directory/ACL work so a refused start has no side effects. */
export async function holdInstanceLock(state: string, role: LaunchConfig['role']): Promise<{ release(): void }> {
  const { Database } = await import('bun:sqlite');
  try { await lstat(state); } catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') throw new Error(`Explicit complete initialization required: run ${role} --init first (state ${state} is missing)`); throw error; }
  privateSqliteSync(join(state, 'instance-lock.sqlite'));
  const db = new Database(join(state, 'instance-lock.sqlite'), { create: true, strict: true });
  try { db.exec('CREATE TABLE IF NOT EXISTS lock (id INTEGER); BEGIN IMMEDIATE'); }
  catch { db.close(); throw new Error(`An axbridge ${role} is already running for ${state}; stop it first (q/Ctrl+C in its console, or the service task)`); }
  return { release() { try { db.exec('ROLLBACK'); } catch { /* already released */ } db.close(); } };
}
