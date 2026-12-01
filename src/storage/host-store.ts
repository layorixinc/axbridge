import { Database } from 'bun:sqlite';
import { isBridgeId, type BridgeDefinition, type BridgeRegistration } from '../bridge/model';
import type { BridgeSaveResult } from '../bridge/ports';
import type { HostStore } from './contracts';
import { createPublicationRepository, createPublicationTable } from './publications';

const APPLICATION_ID = 0x41584252; // AXBR; refuse unrelated SQLite files.
const SCHEMA_VERSION = 2;
const columns = 'id, owner_id AS ownerId, connector_id AS connectorId, desired_state AS desiredState, revision';

function validateDefinition(value: BridgeDefinition) {
  if (typeof value.id !== 'string' || !isBridgeId(value.id)
      || typeof value.ownerId !== 'string' || !value.ownerId.trim()
      || typeof value.connectorId !== 'string' || !value.connectorId.trim()
      || !['published', 'unpublished'].includes(value.desiredState)) {
    throw new TypeError('Invalid bridge definition');
  }
}

/** Filesystem-only platform metadata store; never opens an application's database by fallback. */
export function openHostStore(path: string): HostStore {
  if (!path.trim() || path === ':memory:' || path.startsWith('file:')) {
    throw new TypeError('A filesystem database path is required');
  }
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
      } else if (![1, SCHEMA_VERSION].includes(version) || application !== APPLICATION_ID) {
        throw new Error('Unsupported host store version or database identity');
      }
      if (version < 2) {
        createPublicationTable(db);
        db.run(`PRAGMA user_version = ${SCHEMA_VERSION}`);
      }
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
    const save = db.transaction((definition: BridgeDefinition, expectedRevision: number | null): BridgeSaveResult => {
      const current = get(definition.id);
      if (expectedRevision === null) {
        if (current) return { saved: false, current };
        const registration = insert.get(definition.id, definition.ownerId, definition.connectorId, definition.desiredState);
        if (!registration) throw new Error('Bridge insertion did not produce a registration');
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
