import { expect, test } from 'bun:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createSetupBackend } from '../src/setup/backend';
import { openSetupRepository } from '../src/setup/repository';
import type { Publication } from '../src/mcp/publication';
test('locking an unlocked profile cancels its in-flight explicit test before closing the vault', async () => {
 const root = await mkdtemp(join(tmpdir(), 'axbridge-setup-lock-')), started = Promise.withResolvers<void>(), aborted = Promise.withResolvers<void>();
 const app = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(request) { started.resolve(); await new Promise<void>(resolve => { request.signal.addEventListener('abort', () => { aborted.resolve(); resolve(); }, { once: true }); }); return new Response('ended'); } });
 const policy: Publication = { version: 1, mode: 'http', endpoint: app.url.origin + '/api', allowWrites: false, tools: [{ name: 'read', description: 'Read delayed', access: 'read', enabled: true, inputSchema: { type: 'object', properties: {} }, mapping: { kind: 'http', method: 'GET', path: '/read', pathParams: {}, query: {}, body: {} } }] };
 let backend: Awaited<ReturnType<typeof createSetupBackend>> | undefined;
 const lifetime = new AbortController();
 try {
  const repository = await openSetupRepository({ directory: join(root, 'setup') });
  const h = await repository.create({ displayName: 'Synthetic', endpoint: policy.endpoint, hostOrigin: 'https://host.example', tunnelOrigin: 'https://connect.example' }, 'synthetic-passphrase', policy);
  const id = h.metadata.id; await h.close(); await repository.close();
  backend = await createSetupBackend({ directory: join(root, 'setup'), signal: lifetime.signal, assets: async () => { throw new Error('Native start not part of this scenario'); } });
  await backend.backend.unlock({ id, passphrase: 'synthetic-passphrase' }, lifetime.signal);
  const call = backend.backend.test({ profileId: id, publication: policy, name: 'read', args: {}, confirmWrite: false, consent: true }, lifetime.signal).catch(() => null);
  await started.promise;
  const lock = backend.backend.lock({ id }, lifetime.signal);
  const outcome = await Promise.race([aborted.promise.then(() => 'cancelled'), new Promise(resolve => setTimeout(() => resolve('still_waiting'), 1500))]);
  expect(outcome).toBe('cancelled'); await call; await lock;
  expect((await backend.backend.list())[0]?.status).toBe('locked');
 } finally { lifetime.abort(); await backend?.close(); await app.stop(true); await rm(root, { recursive: true, force: true }); }
}, 60000);

test('a profile whose enrollment never completed is reported as unenrolled and refuses edit and start with one code', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-setup-unenrolled-'));
  const policy: Publication = { version: 1, mode: 'http', endpoint: 'http://127.0.0.1:9/api', allowWrites: false, tools: [{ name: 'read', description: 'Read', access: 'read', enabled: true, inputSchema: { type: 'object', properties: {} }, mapping: { kind: 'http', method: 'GET', path: '/read', pathParams: {}, query: {}, body: {} } }] };
  let backend: Awaited<ReturnType<typeof createSetupBackend>> | undefined;
  const lifetime = new AbortController();
  try {
    const repository = await openSetupRepository({ directory: join(root, 'setup') });
    const h = await repository.create({ displayName: 'Synthetic', endpoint: policy.endpoint, hostOrigin: 'https://host.example', tunnelOrigin: 'https://connect.example' }, 'synthetic-passphrase', policy);
    const id = h.metadata.id; await h.close(); await repository.close();
    backend = await createSetupBackend({ directory: join(root, 'setup'), signal: lifetime.signal, assets: async () => { throw new Error('unreachable'); } });
    expect((await backend.backend.list())[0]?.enrolled).toBeUndefined(); // locked: unknown
    const unlocked = await backend.backend.unlock({ id, passphrase: 'synthetic-passphrase' }, lifetime.signal);
    expect(unlocked.enrolled).toBe(false);
    await expect(backend.backend.update({ id, expectedRevision: 1, publication: policy, replaceUpstreamSecret: false, consent: true }, lifetime.signal)).rejects.toMatchObject({ status: 409, code: 'enrollment_incomplete_remove_profile' });
    await expect(backend.backend.start({ id }, lifetime.signal)).rejects.toMatchObject({ status: 409, code: 'enrollment_incomplete_remove_profile' });
    await backend.backend.lock({ id }, lifetime.signal);
  } finally { lifetime.abort(); await backend?.close(); await rm(root, { recursive: true, force: true }); }
}, 30000);
