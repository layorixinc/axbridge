import { afterEach, expect, test } from 'bun:test';
import { Database } from 'bun:sqlite';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { openHostStore } from '../src/storage/host-store';
import { createPublicationService } from '../src/bridge/service';
import { createPublicationServer } from '../src/gateway/management';
import { createBindings } from '../src/tunnel/bindings';
import type { CredentialLease, CredentialVerifier } from '../src/identity/credentials';

const cleanup: Array<() => unknown | Promise<unknown>> = [];
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close(); });
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-publication-')); cleanup.push(() => rm(root, { recursive: true, force: true }));
  const file = join(root, 'host.sqlite'), store = openHostStore(file, { forwardPorts: [17001, 17002, 17003, 17004, 17005, 17006], maxBridges: 8 }); cleanup.push(() => store.close());
  const revoked = new AbortController();
  const owner: CredentialLease = { credentialId: 'owner', principal: { id: 'owner' }, use: 'agent', capabilities: ['bridge:manage'], bridgeIds: ['alpha'], expiresAt: Date.now() + 60_000, revoked: revoked.signal };
  const credentials: CredentialVerifier = { async verify(p) { return p.use === 'agent' && p.authorization === 'Bearer owner' ? owner : p.use === 'agent' && p.authorization === 'Bearer other' ? { ...owner, principal: { id: 'other' } } : null; } };
  let generation = 0, closed = true;
  const bindings = createBindings({ bridges: store.bridges, ports: [45679], nextGeneration: () => ++generation,
    nativeOnline: async () => true, probe: async () => true, portClosed: async () => closed, withdrawalTimeoutMs: 40 });
  const service = createPublicationService({ bridges: store.bridges, operations: store.publications, bindings, credentials }); cleanup.push(() => service.close());
  const create = () => service.createBridge('Bearer owner', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha' });
  const command = (expectedRevision: number, desiredState: 'published' | 'unpublished', requestId = crypto.randomUUID()) => ({ version: 1 as const, bridgeId: 'alpha', expectedRevision, desiredState, requestId });
  return { root, file, store, owner, revoked, bindings, service, credentials, create, command, nativeClosed: (value: boolean) => { closed = value; } };
}
async function terminal(service: ReturnType<typeof createPublicationService>, id: string) {
  for (let i = 0; i < 100; i++) { const result = await service.getOperation('Bearer owner', id); if (result.phase !== 'accepted') return result; await Bun.sleep(5); }
  throw new Error('Operation remained pending');
}

test('owner-scoped creation generates immutable connector identity and rejects supplied authority', async () => {
  const f = await fixture(); const created = await f.create();
  expect(created.phase).toBe('applied');
  const record = f.store.bridges.get('alpha')!;
  expect(record.ownerId).toBe('owner'); expect(record.desiredState).toBe('unpublished');
  expect(record.connectorId).toMatch(/^[a-f0-9-]{36}$/);
  await expect(f.service.setPublication('Bearer other', f.command(1, 'published'))).rejects.toMatchObject({ status: 403 });
  await expect(f.service.createBridge('Bearer owner', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'beta', ownerId: 'other' })).rejects.toMatchObject({ status: 400 });
  expect(f.store.bridges.get('alpha')?.revision).toBe(1); expect(f.store.bridges.get('beta')).toBeNull();
});

test('concurrent CAS has one winner; exact request replay never advances policy twice', async () => {
  const f = await fixture(); await f.create();
  const command = f.command(1, 'published');
  const results = await Promise.allSettled([f.service.setPublication('Bearer owner', command), f.service.setPublication('Bearer owner', f.command(1, 'unpublished'))]);
  expect(results.filter(r => r.status === 'fulfilled')).toHaveLength(1);
  const receipt = (results.find(r => r.status === 'fulfilled') as PromiseFulfilledResult<Awaited<ReturnType<typeof f.service.setPublication>>>).value;
  const replay = await f.service.setPublication('Bearer owner', command);
  expect(replay.operationId).toBe(receipt.operationId); expect(f.store.bridges.get('alpha')?.revision).toBe(2);
  await expect(f.service.setPublication('Bearer owner', { ...command, desiredState: 'unpublished' })).rejects.toMatchObject({ code: 'request_id_reused' });
  expect((await terminal(f.service, receipt.operationId)).phase).toBe('applied');
});

test('unpublish aborts a real binding lease before acceptance and reports failed native cleanup without rollback', async () => {
  const f = await fixture(); await f.create(); await terminal(f.service, (await f.service.setPublication('Bearer owner', f.command(1, 'published'))).operationId);
  const record = f.store.bridges.get('alpha')!;
  const assignment = await f.bindings.provision(record, { ...f.owner, use: 'connector', capabilities: ['connector:connect'] });
  f.nativeClosed(false); expect(await f.bindings.confirm(assignment)).toBe(true);
  const lease = f.bindings.get('alpha')!;
  const result = await f.service.setPublication('Bearer owner', f.command(2, 'unpublished'));
  expect(lease.invalidated.aborted).toBe(true); expect(result.phase).toBe('accepted');
  expect((await f.service.getOperation('Bearer owner', result.operationId)).phase).toBe('accepted');
  expect(await terminal(f.service, result.operationId)).toMatchObject({ phase: 'failed', error: 'native_cleanup_failed' });
  expect(f.store.bridges.get('alpha')).toMatchObject({ desiredState: 'unpublished', revision: 3 });
  f.nativeClosed(true);
  await terminal(f.service, (await f.service.setPublication('Bearer owner', f.command(3, 'published'))).operationId);
  expect((await f.service.getBridge('Bearer owner', 'alpha')).connection).toBe('waiting');
});

test('a rejected command journal insertion rolls back policy without invalidating active access', async () => {
  const f = await fixture(); await f.create();
  await terminal(f.service, (await f.service.setPublication('Bearer owner', f.command(1, 'published'))).operationId);
  const a = await f.bindings.provision(f.store.bridges.get('alpha')!, { ...f.owner, use: 'connector', capabilities: ['connector:connect'] });
  f.nativeClosed(false); await f.bindings.confirm(a); const lease = f.bindings.get('alpha')!;
  using db = new Database(f.file);
  db.exec("CREATE TRIGGER reject_receipt BEFORE INSERT ON publication_operations BEGIN SELECT RAISE(ABORT, 'fixture'); END");
  await expect(f.service.setPublication('Bearer owner', f.command(2, 'unpublished'))).rejects.toThrow();
  expect(f.store.bridges.get('alpha')).toMatchObject({ desiredState: 'published', revision: 2 });
  expect(lease.invalidated.aborted).toBe(false);
});

test('restart preserves desired policy and replay receipts, but interrupted work fails and readiness stays absent', async () => {
  const f = await fixture(); const created = await f.create();
  await f.service.close();
  const request = f.command(1, 'published');
  // Simulate the durable boundary of a crashed worker, before any native side effect.
  const release = f.store.publications.claim();
  const accepted = f.store.publications.accept('owner', { kind: 'publication', command: request }); release();
  const restarted = createPublicationService({ bridges: f.store.bridges, operations: f.store.publications, bindings: f.bindings, credentials: f.credentials }); cleanup.push(() => restarted.close());
  expect(await restarted.getOperation('Bearer owner', accepted.receipt.operationId)).toMatchObject({ phase: 'failed', error: 'interrupted' });
  expect((await restarted.setPublication('Bearer owner', request)).operationId).toBe(accepted.receipt.operationId);
  expect(await restarted.getBridge('Bearer owner', 'alpha')).toMatchObject({ revision: 2, desiredState: 'published', connection: 'waiting' });
  expect((await restarted.getOperation('Bearer owner', created.operationId)).phase).toBe('applied');
});

test('only one lifecycle worker may own a host database', async () => {
  const f = await fixture(), second = openHostStore(f.file, { forwardPorts: [17001, 17002, 17003, 17004, 17005, 17006], maxBridges: 8 }); cleanup.push(() => second.close());
  expect(() => createPublicationService({ bridges: second.bridges, operations: second.publications, bindings: f.bindings, credentials: f.credentials })).toThrow();
});

test('HTTP management rejects browser credentials, wrong hosts and forged actor fields before mutation', async () => {
  const f = await fixture();
  const server = createPublicationServer({ service: f.service, publicOrigin: 'http://127.0.0.1', allowLoopbackHttp: true }); cleanup.push(() => server.close());
  const command = { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha' };
  const rejectedHeaders: Array<Record<string, string>> = [{ origin: 'https://attacker.invalid' }, { cookie: 'session=anything' }, { host: 'attacker.invalid' }];
  for (const headers of rejectedHeaders) {
    const denied = await fetch(server.url + '/bridges', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer owner', ...headers }, body: JSON.stringify(command) });
    expect(denied.status).toBe(403); await denied.body?.cancel();
  }
  const forged = await fetch(server.url + '/bridges', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer owner' }, body: JSON.stringify({ ...command, connectorId: 'chosen-by-client' }) });
  expect(forged.status).toBe(400); await forged.body?.cancel(); expect(f.store.bridges.get('alpha')).toBeNull();
  f.revoked.abort(); await expect(f.create()).rejects.toMatchObject({ status: 403 });
});

test('version-1 migration preserves bridge ownership, connector slot and policy revision', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-publication-v1-'));
  cleanup.push(() => rm(root, { recursive: true, force: true }));
  const file = join(root, 'host.sqlite');
  const original = new Database(file);
  original.exec(`CREATE TABLE bridges (
    id TEXT PRIMARY KEY NOT NULL, owner_id TEXT NOT NULL, connector_id TEXT NOT NULL,
    desired_state TEXT NOT NULL, revision INTEGER NOT NULL
  ) STRICT;
  INSERT INTO bridges VALUES ('alpha','existing-owner','existing-connector','published',7);
  PRAGMA application_id = 1096303186; PRAGMA user_version = 1;`);
  original.close(true);
  const migrated = openHostStore(file, { forwardPorts: [17001, 17002, 17003, 17004, 17005, 17006], maxBridges: 8 }); cleanup.push(() => migrated.close());
  expect(migrated.bridges.get('alpha')).toEqual({ id: 'alpha', ownerId: 'existing-owner', connectorId: 'existing-connector', desiredState: 'published', revision: 7 });
  const release = migrated.publications.claim();
  const accepted = migrated.publications.accept('existing-owner', { kind: 'publication', command: { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: 7, desiredState: 'unpublished' } });
  expect(accepted.receipt).toMatchObject({ revision: 8, phase: 'accepted' });
  release();
});
