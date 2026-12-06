import { afterEach, expect, test } from 'bun:test';
import { Database } from 'bun:sqlite';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { BridgeDefinition } from '../src/bridge/model';
import type { HostStore } from '../src/storage/contracts';
import { openHostStore } from '../src/storage/host-store';

const directories: string[] = [], stores: HostStore[] = [];
afterEach(async () => {
  for (const store of stores.splice(0)) await store.close();
  for (const directory of directories.splice(0)) await rm(directory, { recursive: true, force: true });
});
async function location() {
  const directory = await mkdtemp(join(tmpdir(), 'axbridge-store-test-'));
  directories.push(directory);
  return join(directory, 'host.sqlite');
}
function open(file: string) { const store = openHostStore(file, { forwardPorts: [17001, 17002, 17003, 17004, 17005, 17006], maxBridges: 8 }); stores.push(store); return store; }
const definition: BridgeDefinition = { id: 'alpha', ownerId: 'owner', connectorId: 'connector', desiredState: 'published' };

test('create-only revision starts at 1 and duplicate creation cannot replace ownership', async () => {
  const store = open(await location());
  expect(store.bridges.get('alpha')).toBeNull();
  const created = await store.bridges.save(definition, null);
  expect(created).toEqual({ saved: true, registration: { ...definition, revision: 1 } });
  const duplicate = await store.bridges.save({ ...definition, ownerId: 'attacker' }, null);
  expect(duplicate).toEqual({ saved: false, current: { ...definition, revision: 1 } });
  expect(store.bridges.get('alpha')?.ownerId).toBe('owner');
});

test('matching updates increment once while stale and missing updates change nothing', async () => {
  const store = open(await location());
  await store.bridges.save(definition, null);
  const unpublished = { ...definition, desiredState: 'unpublished' as const };
  expect(await store.bridges.save(unpublished, 1)).toEqual({ saved: true, registration: { ...unpublished, revision: 2 } });
  expect(await store.bridges.save(definition, 1)).toEqual({ saved: false, current: { ...unpublished, revision: 2 } });
  expect(await store.bridges.save({ ...definition, id: 'missing' }, 1)).toEqual({ saved: false, current: null });
  expect(store.bridges.get('alpha')).toEqual({ ...unpublished, revision: 2 });
});

test('matching-revision identity changes are rejected instead of being saved or disguised as conflicts', async () => {
  const store = open(await location());
  await store.bridges.save(definition, null);
  await expect(store.bridges.save({ ...definition, ownerId: 'another-owner' }, 1)).rejects.toBeInstanceOf(TypeError);
  await expect(store.bridges.save({ ...definition, connectorId: 'another-connector' }, 1)).rejects.toBeInstanceOf(TypeError);
  expect(store.bridges.get('alpha')).toEqual({ ...definition, revision: 1 });
});

test('independent handles have fresh reads and exactly one winner for the same base revision', async () => {
  const file = await location();
  const first = open(file), second = open(file);
  await first.bridges.save(definition, null);
  expect(second.bridges.get('alpha')?.revision).toBe(1);
  const results = await Promise.all([
    first.bridges.save({ ...definition, desiredState: 'unpublished' }, 1),
    second.bridges.save(definition, 1),
  ]);
  expect(results.filter(result => result.saved)).toHaveLength(1);
  expect(results.filter(result => !result.saved)).toHaveLength(1);
  expect(first.bridges.get('alpha')?.revision).toBe(2);
  expect(second.bridges.get('alpha')).toEqual(first.bridges.get('alpha'));
});

test('mutating a returned snapshot cannot change persisted authorization state', async () => {
  const store = open(await location());
  await store.bridges.save(definition, null);
  const snapshot = store.bridges.get('alpha')!;
  Object.assign(snapshot, { ownerId: 'tampered', revision: 100 });
  expect(store.bridges.get('alpha')).toEqual({ ...definition, revision: 1 });
});

test('close and reopen retain unpublished intent, identity and exact revision', async () => {
  const file = await location(), store = open(file);
  await store.bridges.save(definition, null);
  await store.bridges.save({ ...definition, desiredState: 'unpublished' }, 1);
  await store.close();
  const reopened = open(file);
  expect(reopened.bridges.get('alpha')).toEqual({ ...definition, desiredState: 'unpublished', revision: 2 });
});

test('a real SQLite trigger failure rolls back both primary and trigger-side changes', async () => {
  const file = await location(), store = open(file);
  await store.bridges.save(definition, null);
  await store.bridges.save({ ...definition, id: 'beta' }, null);
  using inspector = new Database(file);
  inspector.run(`CREATE TRIGGER fail_change AFTER UPDATE ON bridges WHEN NEW.id = 'alpha' BEGIN
    UPDATE bridges SET desired_state = 'unpublished', revision = revision + 1 WHERE id = 'beta';
    SELECT RAISE(ABORT, 'test write failure'); END;`);
  await expect(store.bridges.save({ ...definition, desiredState: 'unpublished' }, 1)).rejects.toThrow();
  expect(store.bridges.get('alpha')).toEqual({ ...definition, revision: 1 });
  expect(store.bridges.get('beta')).toEqual({ ...definition, id: 'beta', revision: 1 });
  inspector.run('DROP TRIGGER fail_change');
  expect((await store.bridges.save({ ...definition, desiredState: 'unpublished' }, 1)).saved).toBe(true);
});

test('opaque identity strings cannot execute SQL or damage another registration', async () => {
  const store = open(await location());
  const hostile = { ...definition, ownerId: "owner'); DROP TABLE bridges; --", connectorId: "connector'" };
  await store.bridges.save(hostile, null);
  await store.bridges.save({ ...definition, id: 'beta' }, null);
  expect(store.bridges.get('alpha')?.ownerId).toBe(hostile.ownerId);
  expect(store.bridges.get('beta')).toEqual({ ...definition, id: 'beta', revision: 1 });
});

test('invalid definitions and invalid expected revisions never mutate a registration', async () => {
  const store = open(await location());
  await store.bridges.save(definition, null);
  for (const revision of [0, -1, 1.5, Number.NaN]) await expect(store.bridges.save(definition, revision)).rejects.toBeInstanceOf(TypeError);
  await expect(store.bridges.save({ ...definition, desiredState: 'invalid' as 'published' }, 1)).rejects.toBeInstanceOf(TypeError);
  expect(store.bridges.get('alpha')).toEqual({ ...definition, revision: 1 });
});

test('closed stores fail instead of reporting missing records or successful writes', async () => {
  const store = open(await location());
  await store.bridges.save(definition, null);
  await store.close();
  await store.close();
  expect(() => store.bridges.get('alpha')).toThrow();
  await expect(store.bridges.save(definition, 1)).rejects.toThrow();
});

test('an unrelated application database is refused without changing its bytes or private data', async () => {
  const file = await location();
  const privateDb = new Database(file);
  privateDb.run("CREATE TABLE private_records (value TEXT); INSERT INTO private_records VALUES ('private');");
  privateDb.close(true);
  const before = await readFile(file);
  expect(() => openHostStore(file)).toThrow();
  expect(await readFile(file)).toEqual(before);
  using inspector = new Database(file, { readonly: true });
  expect(inspector.query<{ value: string }, []>('SELECT value FROM private_records').get()?.value).toBe('private');
});

test('an unsupported version and a corrupted file fail without reset', async () => {
  const file = await location();
  const store = open(file);
  await store.bridges.save(definition, null);
  await store.close();
  const inspector = new Database(file);
  inspector.run('PRAGMA user_version = 999');
  inspector.close(true);
  const future = await readFile(file);
  expect(() => openHostStore(file)).toThrow();
  expect(await readFile(file)).toEqual(future);
  const corrupt = await location();
  await writeFile(corrupt, 'not a sqlite database');
  expect(() => openHostStore(corrupt)).toThrow();
  expect(await readFile(corrupt, 'utf8')).toBe('not a sqlite database');
});

test('invalid stored authorization state is unavailable rather than silently trusted', async () => {
  const file = await location(), store = open(file);
  await store.bridges.save(definition, null);
  using inspector = new Database(file);
  inspector.run("PRAGMA ignore_check_constraints = ON; UPDATE bridges SET desired_state = 'broken' WHERE id = 'alpha';");
  expect(() => store.bridges.get('alpha')).toThrow();
});

test('revision exhaustion cannot wrap or lose an accepted state', async () => {
  const file = await location(), store = open(file);
  await store.bridges.save(definition, null);
  using inspector = new Database(file);
  inspector.run('UPDATE bridges SET revision = 9007199254740991');
  await expect(store.bridges.save({ ...definition, desiredState: 'unpublished' }, Number.MAX_SAFE_INTEGER)).rejects.toBeInstanceOf(RangeError);
  expect(store.bridges.get('alpha')?.revision).toBe(Number.MAX_SAFE_INTEGER);
  expect(store.bridges.get('alpha')?.desiredState).toBe('published');
});

test('a durable store cannot silently open an in-memory database or SQLite URI', () => {
  for (const file of ['', ':memory:', 'file::memory:?cache=shared']) {
    expect(() => openHostStore(file)).toThrow();
  }
});
