import { expect, test } from 'bun:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openHostStore } from '../src/storage/host-store';
import { isReservedBridgeId } from '../src/bridge/model';

test('reserved names are refused as bridge IDs', () => {
  for (const id of ['auth', 'owner', 'api', 'b', 'mcp', 'resources', 'connectors', 'bindings', 'setup', 'well-known']) expect(isReservedBridgeId(id)).toBe(true);
  expect(isReservedBridgeId('axcanvas')).toBe(false);
});

test('bridges are created with reserved ports from a pool, listed per owner, bounded, and tombstoned on deletion', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-catalog-'));
  const store = openHostStore(join(root, 'host.sqlite'), { forwardPorts: [17001, 17002, 17003, 17004, 17005, 17006, 17007], maxBridges: 2 });
  try {
    const a = await store.bridges.save({ id: 'alpha', ownerId: 'owner', connectorId: 'c1', desiredState: 'unpublished' }, null);
    expect(a.saved).toBe(true);
    expect(store.bridges.ports('alpha')).toEqual([17001, 17002, 17003]);
    expect(store.bridges.list('owner').map(b => b.id)).toEqual(['alpha']);
    expect(store.bridges.list('other')).toEqual([]);
    for (const id of ['auth', 'well-known']) await expect(store.bridges.save({ id, ownerId: 'owner', connectorId: 'c1', desiredState: 'unpublished' }, null)).rejects.toThrow(/reserved/);
    expect((await store.bridges.save({ id: 'beta', ownerId: 'owner', connectorId: 'c2', desiredState: 'unpublished' }, null)).saved).toBe(true);
    expect(store.bridges.ports('beta')).toEqual([17004, 17005, 17006]);
    await expect(store.bridges.save({ id: 'gamma', ownerId: 'owner', connectorId: 'c3', desiredState: 'unpublished' }, null)).rejects.toThrow(/limit/);
    await store.bridges.remove('beta');
    expect(store.bridges.get('beta')).toBeNull(); expect(store.bridges.ports('beta')).toEqual([]);
    expect(store.bridges.isTombstoned('beta')).toBe(true);
    await expect(store.bridges.save({ id: 'beta', ownerId: 'owner', connectorId: 'c2', desiredState: 'unpublished' }, null)).rejects.toThrow(/deleted/);
    // Released ports are reusable; a pool with fewer than three free ports refuses creation.
    expect((await store.bridges.save({ id: 'gamma', ownerId: 'owner', connectorId: 'c3', desiredState: 'unpublished' }, null)).saved).toBe(true);
    expect(store.bridges.ports('gamma')).toEqual([17004, 17005, 17006]);
    await store.bridges.remove('gamma');
    const small = openHostStore(join(root, 'small.sqlite'), { forwardPorts: [18001, 18002], maxBridges: 4 });
    try { await expect(small.bridges.save({ id: 'x', ownerId: 'owner', connectorId: 'c', desiredState: 'unpublished' }, null)).rejects.toThrow(/forward_ports_exhausted/); }
    finally { await small.close(); }
  } finally { await store.close(); await rm(root, { recursive: true, force: true }); }
});

test('a v2 store with pre-existing bridges gains port reservations on upgrade from the pool in id order', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-catalog-upgrade-'));
  try {
    const legacy = openHostStore(join(root, 'host.sqlite'), { forwardPorts: [17001, 17002, 17003, 17004, 17005, 17006], maxBridges: 4 });
    await legacy.bridges.save({ id: 'beta', ownerId: 'owner', connectorId: 'c', desiredState: 'published' }, null);
    await legacy.close();
    const { Database } = await import('bun:sqlite');
    const db = new Database(join(root, 'host.sqlite')); db.run('DROP TABLE bridge_ports'); db.run('DROP TABLE bridge_tombstones'); db.run('PRAGMA user_version=2'); db.close();
    const upgraded = openHostStore(join(root, 'host.sqlite'), { forwardPorts: [17001, 17002, 17003, 17004, 17005, 17006], maxBridges: 4 });
    try { expect(upgraded.bridges.ports('beta')).toEqual([17001, 17002, 17003]); expect(upgraded.bridges.get('beta')?.desiredState).toBe('published'); }
    finally { await upgraded.close(); }
  } finally { await rm(root, { recursive: true, force: true }); }
});
