import { Database } from 'bun:sqlite';
import { privateSqliteSync } from '../secrets/vault-files';
import type { BridgeRegistration } from '../bridge/model';
import type { BridgeSaveResult } from '../bridge/ports';
import { PublicationError, type PublicationMutation, type PublicationRepository } from '../bridge/publications';
import { CreateBridgeCommandSchema, OperationReceiptSchema, PublicationCommandSchema, type OperationReceipt } from '../wire/contracts';

export function createPublicationTable(db: Database) {
  db.exec(`CREATE TABLE publication_operations (
    operation_id TEXT PRIMARY KEY NOT NULL, owner_id TEXT NOT NULL,
    request_id TEXT NOT NULL, command TEXT NOT NULL, receipt TEXT NOT NULL,
    UNIQUE(owner_id, request_id)
  ) STRICT`);
}
interface Row { operationId: string; ownerId: string; requestId: string; command: string; receipt: string }
const columns = 'operation_id AS operationId, owner_id AS ownerId, request_id AS requestId, command, receipt';

export function createPublicationRepository(options: {
  db: Database; path: string; guard(): void;
  get(id: string): BridgeRegistration | null;
  save(definition: BridgeRegistration | { id: string; ownerId: string; connectorId: string; desiredState: 'unpublished' }, revision: number | null): BridgeSaveResult;
}): PublicationRepository & { close(): void } {
  const { db } = options;
  const byId = db.query<Row, [string]>(`SELECT ${columns} FROM publication_operations WHERE operation_id=?`);
  const byRequest = db.query<Row, [string, string]>(`SELECT ${columns} FROM publication_operations WHERE owner_id=? AND request_id=?`);
  const insert = db.query('INSERT INTO publication_operations(operation_id,owner_id,request_id,command,receipt) VALUES(?,?,?,?,?)');
  const update = db.query('UPDATE publication_operations SET receipt=? WHERE operation_id=?');
  let lock: Database | undefined;
  function receipt(row: Row): OperationReceipt {
    try {
      const result = OperationReceiptSchema.parse(JSON.parse(row.receipt));
      if (result.operationId !== row.operationId) throw new Error();
      return result;
    } catch { throw new Error('Invalid stored publication receipt'); }
  }
  const accept = db.transaction((ownerId: string, input: PublicationMutation) => {
    const command = input.kind === 'create' ? CreateBridgeCommandSchema.parse(input.command) : PublicationCommandSchema.parse(input.command);
    const canonical = JSON.stringify({ kind: input.kind, command });
    const previous = byRequest.get(ownerId, command.requestId);
    if (previous) {
      if (previous.command !== canonical) throw new PublicationError(409, 'request_id_reused');
      return { fresh: false, receipt: receipt(previous) };
    }
    const count = db.query<{ count: number }, []>('SELECT COUNT(*) AS count FROM publication_operations').get()!.count;
    if (count >= 10_000) throw new PublicationError(429, 'publication_journal_full');
    const current = options.get(command.bridgeId);
    if (current && current.ownerId !== ownerId) throw new PublicationError(403, 'bridge_management_forbidden');
    let saved: BridgeSaveResult;
    if (input.kind === 'create') {
      if (current) throw new PublicationError(409, 'bridge_exists');
      try { saved = options.save({ id: command.bridgeId, ownerId, connectorId: crypto.randomUUID(), desiredState: 'unpublished' }, null); }
      catch (error) {
        const message = error instanceof Error ? error.message : '';
        if (/reserved/.test(message)) throw new PublicationError(400, 'bridge_name_reserved');
        if (/deleted/.test(message)) throw new PublicationError(409, 'bridge_name_retired');
        if (/limit/.test(message)) throw new PublicationError(409, 'bridge_limit_reached');
        if (/forward_ports_exhausted/.test(message)) throw new PublicationError(409, 'forward_ports_exhausted');
        throw error;
      }
    } else {
      const publication = PublicationCommandSchema.parse(command);
      if (!current) throw new PublicationError(404, 'bridge_not_found');
      if (current.revision !== publication.expectedRevision) throw new PublicationError(409, 'revision_conflict');
      saved = options.save({ ...current, desiredState: publication.desiredState }, publication.expectedRevision);
    }
    if (!saved.saved) throw new PublicationError(409, 'revision_conflict');
    const result: OperationReceipt = { version: 1, operationId: crypto.randomUUID(), bridgeId: command.bridgeId, revision: saved.registration.revision,
      phase: input.kind === 'create' ? 'applied' : 'accepted' };
    insert.run(result.operationId, ownerId, command.requestId, canonical, JSON.stringify(result));
    return { fresh: true, receipt: result };
  });
  return {
    claim() {
      options.guard(); if (lock) throw new Error('Publication worker already running');
      privateSqliteSync(options.path + '.publication-lock.sqlite');
      const owned = new Database(options.path + '.publication-lock.sqlite', { create: true, strict: true });
      try {
        owned.exec('BEGIN IMMEDIATE');
        db.transaction(() => {
          const interrupted = db.query<Row, []>(`SELECT ${columns} FROM publication_operations WHERE json_extract(receipt,'$.phase')='accepted'`).all();
          for (const row of interrupted) update.run(JSON.stringify({ ...receipt(row), phase: 'failed', error: 'interrupted' }), row.operationId);
        }).immediate();
        lock = owned;
      } catch (error) { owned.close(true); throw error; }
      return () => { if (lock === owned) { lock = undefined; owned.close(true); } };
    },
    accept(ownerId, input) {
      options.guard(); if (!lock) throw new Error('Publication worker not claimed');
      if (!ownerId.trim()) throw new TypeError('Verified owner required');
      return accept.immediate(ownerId, input);
    },
    get(id) {
      options.guard(); const row = byId.get(id);
      return row ? { ownerId: row.ownerId, requestId: row.requestId, receipt: receipt(row) } : null;
    },
    byRequest(ownerId, requestId) {
      options.guard(); const row = byRequest.get(ownerId, requestId);
      return row ? { ownerId: row.ownerId, requestId: row.requestId, receipt: receipt(row) } : null;
    },
    finish(id, error) {
      options.guard(); if (!lock) throw new Error('Publication worker not claimed');
      return db.transaction(() => {
        const row = byId.get(id); if (!row) throw new Error('Publication operation missing');
        const current = receipt(row); if (current.phase !== 'accepted') return current;
        const { phase: _, ...base } = current;
        const next: OperationReceipt = error ? { ...base, phase: 'failed', error } : { ...base, phase: 'applied' };
        update.run(JSON.stringify(next), id); return next;
      }).immediate();
    },
    close() { if (lock) { lock.close(true); lock = undefined; } },
  };
}
