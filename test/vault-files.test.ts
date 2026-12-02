import { expect, test } from 'bun:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { privateDirectory, privatePaths, readPrivate, writePrivate } from '../src/secrets/vault-files';

test('new private files remain readable under strict owner policy, including elevated Windows tokens', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-file-owner-'));
  try {
    const directory = await privateDirectory(join(root, 'private'), true), path = join(directory, 'credential');
    const bytes = new TextEncoder().encode('synthetic-' + crypto.randomUUID());
    await writePrivate(path, bytes);
    await privatePaths([path]);
    expect(await readPrivate(path, 1024)).toEqual(bytes);
    await expect(writePrivate(path, new TextEncoder().encode('replacement'))).rejects.toThrow();
    expect(await readPrivate(path, 1024)).toEqual(bytes);
  } finally { await rm(root, { recursive: true, force: true }); }
}, 30000);
