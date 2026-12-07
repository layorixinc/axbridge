import { Database } from 'bun:sqlite';
import { privateSqliteSync } from '../secrets/vault-files';
import { isBridgeId, isReservedBridgeId, PORTS_PER_BRIDGE, type BridgeDefinition, type BridgeRegistration } from '../bridge/model';
import type { BridgeSaveResult } from '../bridge/ports';
import type { HostStore } from './contracts';
import { createPublicationRepository, createPublicationTable } from './publications';

const APPLICATION_ID = 0x41584252; // AXBR; refuse unrelated SQLite files.
const SCHEMA_VERSION = 3;
const columns = 'id, owner_id AS ownerId, connector_id AS connectorId, desired_state AS desiredState, revision';
export interface HostStoreOptions { forwardPorts: readonly number[]; maxBridges: number }
const DEFAULT_OPTIONS: HostStoreOptions = { forwardPorts: [], maxBridges: 32 };

function validateDefinition(value: BridgeDefinition) {
  if (typeof value.id !== 'string' || !isBridgeId(value.id)
      || typeof value.ownerId !== 'string' || !value.ownerId.trim()
      || typeof value.connectorId !== 'string' || !value.connectorId.trim()
      || !['published', 'unpublished'].includes(value.desiredState)) {
    throw new TypeError('Invalid bridge definition');
  }
}

/** Filesystem-only platform metadata store; never opens an application's database by fallback. */
export function openHostStore(path: string, options: HostStoreOptions = DEFAULT_OPTIONS): HostStore {
  const pool = [...new Set(options.forwardPorts)];
  if (pool.length !== options.forwardPorts.length || pool.some(p => !Number.isInteger(p) || p < 1024 || p > 65535)
      || !Number.isSafeInteger(options.maxBridges) || options.maxBridges < 1 || options.maxBridges > 1024) throw new TypeError('Invalid host store options');
  if (!path.trim() || path === ':memory:' || path.startsWith('file:')) {
    throw new TypeError('A filesystem database path is required');
  }
  privateSqliteSync(path);
  const db = new Database(path, { strict: true });
  try {
    db.run('PRAGMA busy_timeout = 5000');
    db.transaction(() => {
      const version = db.query<{ user_version: number }, []>('PRAGMA user_version').get()!.user_version;
      const application = db.query<{ application_id: number }, []>('PRAGMA application_id').get()!.application_id;
      if (version === 0 && application === 0) {
        const existing = db.query("SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' LIMIT 1").get();
        if (existing) throw new Error('Refusing an unrelated nonempty database');
        db.run(`CREATE TABLE bridges (
          id TEXT PRIMARY KEY NOT NULL,
          owner_id TEXT NOT NULL CHECK(length(trim(owner_id)) > 0),
          connector_id TEXT NOT NULL CHECK(length(trim(connector_id)) > 0),
          desired_state TEXT NOT NULL CHECK(desired_state IN ('published', 'unpublished')),
          revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991)
        ) STRICT;
        PRAGMA application_id = ${APPLICATION_ID};
        PRAGMA user_version = ${SCHEMA_VERSION};`);
      } else if (![1, 2, SCHEMA_VERSION].includes(version) || application !== APPLICATION_ID) {
        throw new Error('Unsupported host store version or database identity');
      }
      if (version < 2) createPublicationTable(db);
      if (version < 3) {
        db.run(`CREATE TABLE bridge_ports (port INTEGER PRIMARY KEY NOT NULL, bridge_id TEXT NOT NULL REFERENCES bridges(id)) STRICT;
          CREATE INDEX bridge_ports_bridge ON bridge_ports(bridge_id);
          CREATE TABLE bridge_tombstones (id TEXT PRIMARY KEY NOT NULL, deleted_at INTEGER NOT NULL) STRICT;`);
        // Existing bridges (configuration-era) receive reservations from the pool in id order; an exhausted pool fails the upgrade closed.
        const existing = db.query<{ id: string }, []>('SELECT id FROM bridges ORDER BY id').all();
        const free = [...pool];
        for (const { id } of existing) {
          if (free.length < PORTS_PER_BRIDGE) throw new Error('forward_ports_exhausted during bridge port migration; enlarge forwardPorts');
          for (const port of free.splice(0, PORTS_PER_BRIDGE)) db.run('INSERT INTO bridge_ports (port, bridge_id) VALUES (?, ?)', [port, id]);
        }
      }
      if (version < SCHEMA_VERSION) db.run(`PRAGMA user_version = ${SCHEMA_VERSION}`);
    }).immediate();
    const mode = db.query<{ journal_mode: string }, []>('PRAGMA journal_mode = WAL').get();
    if (mode?.journal_mode !== 'wal') throw new Error('Host store requires WAL support');
    db.run('PRAGMA synchronous = FULL');
    const select = db.query<BridgeRegistration, [string]>(`SELECT ${columns} FROM bridges WHERE id = ?`);
    const insert = db.query<BridgeRegistration, [string, string, string, string]>(
      `INSERT INTO bridges (id, owner_id, connector_id, desired_state, revision) VALUES (?, ?, ?, ?, 1) RETURNING ${columns}`,
    );
    const update = db.query<BridgeRegistration, [string, string, number]>(
      `UPDATE bridges SET desired_state = ?, revision = revision + 1 WHERE id = ? AND revision = ? RETURNING ${columns}`,
    );
    let closed = false;
    const get = (id: string): BridgeRegistration | null => {
      if (closed) throw new Error('Host store is closed');
      const record = select.get(id);
      if (record) {
        validateDefinition(record);
        if (!Number.isSafeInteger(record.revision) || record.revision < 1) throw new Error('Invalid stored bridge revision');
      }
      return record;
    };
    const portsOf = db.query<{ port: number }, [string]>('SELECT port FROM bridge_ports WHERE bridge_id = ? ORDER BY port');
    const usedPorts = db.query<{ port: number }, []>('SELECT port FROM bridge_ports');
    const countOwned = db.query<{ count: number }, [string]>('SELECT COUNT(*) AS count FROM bridges WHERE owner_id = ?');
    const listOwned = db.query<BridgeRegistration, [string]>(`SELECT ${columns} FROM bridges WHERE owner_id = ? ORDER BY rowid`);
    const tombstone = db.query<{ id: string }, [string]>('SELECT id FROM bridge_tombstones WHERE id = ?');
    const save = db.transaction((definition: BridgeDefinition, expectedRevision: number | null): BridgeSaveResult => {
      const current = get(definition.id);
      if (expectedRevision === null) {
        if (current) return { saved: false, current };
        if (isReservedBridgeId(definition.id)) throw new Error('Bridge name is reserved');
        if (tombstone.get(definition.id)) throw new Error('Bridge name was deleted and cannot be reused');
        if (countOwned.get(definition.ownerId)!.count >= options.maxBridges) throw new Error('Bridge limit reached for this owner');
        const used = new Set(usedPorts.all().map(row => row.port)), free = pool.filter(port => !used.has(port));
        if (free.length < PORTS_PER_BRIDGE) throw new Error('forward_ports_exhausted');
        const registration = insert.get(definition.id, definition.ownerId, definition.connectorId, definition.desiredState);
        if (!registration) throw new Error('Bridge insertion did not produce a registration');
        for (const port of free.slice(0, PORTS_PER_BRIDGE)) db.run('INSERT INTO bridge_ports (port, bridge_id) VALUES (?, ?)', [port, definition.id]);
        return { saved: true, registration };
      }
      if (!current || current.revision !== expectedRevision) return { saved: false, current };
      if (current.ownerId !== definition.ownerId || current.connectorId !== definition.connectorId) {
        throw new TypeError('Bridge owner and connector are immutable');
      }
      if (current.revision === Number.MAX_SAFE_INTEGER) throw new RangeError('Bridge revision exhausted');
      const registration = update.get(definition.desiredState, definition.id, expectedRevision);
      if (!registration) throw new Error('Bridge update did not produce a registration');
      return { saved: true, registration };
    });
    const remove = db.transaction((id: string) => {
      if (!get(id)) throw new Error('Bridge not found');
      db.run('DELETE FROM bridge_ports WHERE bridge_id = ?', [id]);
      db.run('DELETE FROM bridges WHERE id = ?', [id]);
      db.run('INSERT INTO bridge_tombstones (id, deleted_at) VALUES (?, ?)', [id, Date.now()]);
    });
    const publications = createPublicationRepository({
      db, path, get, save: (definition, revision) => save.immediate(definition, revision),
      guard() { if (closed) throw new Error('Host store is closed'); },
    });
    return {
      publications,
      bridges: {
        get,
        async save(definition, expectedRevision) {
          if (closed) throw new Error('Host store is closed');
          validateDefinition(definition);
          if (expectedRevision !== null && (!Number.isSafeInteger(expectedRevision) || expectedRevision < 1)) {
            throw new TypeError('Expected revision must be null or a positive safe integer');
          }
          return save.immediate(definition, expectedRevision);
        },
        list(ownerId) { if (closed) throw new Error('Host store is closed'); return listOwned.all(ownerId).map(record => { validateDefinition(record); return record; }); },
        ports(id) { if (closed) throw new Error('Host store is closed'); return isBridgeId(id) ? portsOf.all(id).map(row => row.port) : []; },
        async remove(id) { if (closed) throw new Error('Host store is closed'); if (!isBridgeId(id)) throw new TypeError('Invalid bridge ID'); remove.immediate(id); },
        isTombstoned(id) { if (closed) throw new Error('Host store is closed'); return isBridgeId(id) && Boolean(tombstone.get(id)); },
      },
      async close() {
        if (!closed) { publications.close(); db.close(true); closed = true; }
      },
    };
  } catch (error) {
    db.close(true);
    throw error;
  }
}
