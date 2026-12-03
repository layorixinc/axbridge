import { expect, test } from 'bun:test';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openSetupRepository } from '../src/setup/repository';
import type { Publication } from '../src/mcp/publication';
const policy: Publication = { version: 1, mode: 'http', endpoint: 'http://127.0.0.1:5555/api', allowWrites: false, tools: [{ name: 'read', description: 'Read', access: 'read', enabled: true, inputSchema: { type: 'object', properties: {}, additionalProperties: false }, mapping: { kind: 'http', method: 'GET', path: '/api', pathParams: {}, query: {}, body: {} } }] };
test('profiles persist encrypted policy and credentials, reject stale updates and require explicit unlock after reopen', async () => {
 const root = await mkdtemp(join(tmpdir(), 'axbridge-setup-repository-')), directory = join(root, 'profiles');
 let repository: Awaited<ReturnType<typeof openSetupRepository>> | undefined;
 try {
  repository = await openSetupRepository({ directory });
  await expect(openSetupRepository({ directory })).rejects.toThrow();
  const handle = await repository.create({ displayName: 'Synthetic', hostOrigin: 'https://bridge.example', tunnelOrigin: 'https://connect.example', endpoint: policy.endpoint }, 'synthetic-passphrase', policy, 'synthetic-upstream-secret');
  const id = handle.metadata.id;
  expect((await handle.load()).revision).toBe(1);
  const updated = await handle.replace(1, { ...policy, allowWrites: true }, undefined, false); expect(updated.revision).toBe(2);
  await expect(handle.replace(1, policy, undefined, false)).rejects.toMatchObject({ code: 'revision_conflict' });
  await expect(handle.replace(2, { ...policy, endpoint: 'http://127.0.0.1:5556/api' }, undefined, false)).rejects.toMatchObject({ code: 'immutable_destination' });
  expect(await readFile(join(handle.directory, 'metadata.json'), 'utf8')).not.toContain('synthetic-upstream-secret');
  expect((await readFile(join(handle.directory, 'vault', 'secrets.age'))).includes(Buffer.from('synthetic-upstream-secret'))).toBe(false);
  await handle.close(); await repository.close(); repository = await openSetupRepository({ directory });
  expect((await repository.list())[0]?.metadata?.displayName).toBe('Synthetic');
  await expect(repository.open(id, 'wrong')).rejects.toMatchObject({ code: 'unlock_failed' });
  const reopened = await repository.open(id, 'synthetic-passphrase'); expect((await reopened.load()).upstreamBearerToken).toBe('synthetic-upstream-secret');
  expect((await reopened.load()).revision).toBe(2);
  await expect(repository.remove(id)).rejects.toMatchObject({ code: 'profile_unlocked' });
  await reopened.close(); await repository.remove(id); expect(await repository.list()).toEqual([]);
  await expect(repository.open('../outside', 'synthetic')).rejects.toMatchObject({ code: 'invalid_profile_id' });
 } finally { await repository?.close(); await rm(root, { recursive: true, force: true }); }
}, 60000);
