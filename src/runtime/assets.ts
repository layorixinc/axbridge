import { join } from 'node:path';
import { chmod, lstat, rename, unlink } from 'node:fs/promises';
import type { NativeAssets, NativeEngine } from './contracts';
import { privateDirectory, privatePaths, readPrivate, writePrivate } from '../secrets/vault-files';

export interface NativeAssetEntry {
  readonly engine: NativeEngine;
  readonly version: string;
  readonly sha256: string;
  readonly bytes: Uint8Array;
  readonly notices: string;
}
export function digest(bytes: Uint8Array): string { return new Bun.CryptoHasher('sha256').update(bytes).digest('hex'); }

/** Release inputs are trusted pinned build assets, never wire/API inputs or PATH lookups. */
export async function createNativeAssets(input: { directory: string; entries: readonly NativeAssetEntry[] }): Promise<NativeAssets> {
  let directory: string;
  try { directory = await privateDirectory(input.directory, true); }
  catch (error) {
    if (!(error && typeof error === 'object' && 'code' in error && error.code === 'EEXIST')) throw error;
    directory = await privateDirectory(input.directory, false);
  }
  const entries = new Map<NativeEngine, NativeAssetEntry>();
  for (const entry of input.entries) {
    if (!['frpc', 'frps', 'cloudflared'].includes(entry.engine) || entries.has(entry.engine)
        || !/^[a-zA-Z0-9.-]{1,64}$/.test(entry.version) || !/^[a-f0-9]{64}$/.test(entry.sha256) || !entry.notices.trim()) throw new TypeError('Invalid native release manifest');
    entries.set(entry.engine, entry);
  }
  return {
    async resolve(engine) {
      const entry = entries.get(engine);
      if (!entry) throw new Error('Native engine not supplied');
      if (digest(entry.bytes) !== entry.sha256) throw new Error('Native asset digest mismatch');
      const path = join(directory, `${engine}-${entry.version}${process.platform === 'win32' ? '.exe' : ''}`);
      const temporary = join(directory, `.native-${crypto.randomUUID()}`);
      try {
        try { await lstat(path); }
        catch (error) {
          if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
          await writePrivate(temporary, entry.bytes);
          await rename(temporary, path);
        }
      } finally {
        try { await unlink(temporary); } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
      }
      if (process.platform !== 'win32') await chmod(path, 0o700);
      await privatePaths([path]);
      if (digest(await readPrivate(path, 256 * 1024 * 1024)) !== entry.sha256) throw new Error('Cached native digest mismatch');
      const notice = join(directory, `${engine}-${entry.version}.NOTICE`);
      try { await writePrivate(notice, new TextEncoder().encode(entry.notices)); }
      catch (error) { if (!(error && typeof error === 'object' && 'code' in error && error.code === 'EEXIST')) throw error; }
      return { engine, path, version: entry.version, sha256: entry.sha256 };
    },
  };
}
