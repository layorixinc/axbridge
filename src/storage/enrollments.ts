import type { Database } from 'bun:sqlite';
import * as z from 'zod/v4';
import { CredentialDefinitionSchema, credentialPrincipalId, type CredentialCatalog, type CredentialDefinition } from '../identity/records';
import { EnrollmentError, EnrollmentOperationSchema, EnrollmentSeedSchema, IssuerClientSchema, enrollmentHash, type EnrollmentOperation, type EnrollmentRepository } from '../connector/enrollment-records';

/** Matches the host binding retire grace: a predecessor may finish in-flight work this long after its credential expiry. */
const RETIRE_GRACE_MS = 130_000;
/** Same connection/transaction as credential insertion: never ATTACH separate WAL databases. */
export function createEnrollmentRepository(db: Database, catalog: CredentialCatalog): EnrollmentRepository {
  const select = 'SELECT state, record FROM enrollments';
  const byId = db.query<unknown, [string]>(select + ' WHERE id=?');
  const byHash = db.query<unknown, [string]>(select + ' WHERE token_hash=?');
  const byClient = db.query<unknown, [string]>(select + ' WHERE client_key=?');
  const byCredential = db.query<unknown, [string]>(select + " WHERE current_credential_id=? AND state='registered'");
  const recent = db.query<unknown, [string]>(select + " WHERE json_extract(record, '$.bridgeId')=? ORDER BY rowid DESC LIMIT 100");
  const update = db.query('UPDATE enrollments SET state=?,record=?,client_key=?,current_credential_id=? WHERE id=?');
  const rowSchema = z.object({ state: z.string(), record: z.string() }).strict();
  function decode(value: unknown): EnrollmentOperation | null {
    if (value === null) return null;
    try { const row = rowSchema.parse(value), record = EnrollmentOperationSchema.parse(JSON.parse(row.record));
      if (record.state !== row.state) throw new Error(); return record;
    } catch { throw new Error('Invalid enrollment metadata'); }
  }
  function get(id: string) { return decode(byId.get(z.uuid().parse(id))); }
  function required(id: string) { const op = get(id); if (!op) throw new EnrollmentError(404, 'enrollment_not_found'); return op; }
  function persist(op: EnrollmentOperation) {
    const value = EnrollmentOperationSchema.parse(op);
    update.run(value.state, JSON.stringify(value), value.client ? JSON.stringify([value.client.issuer, value.client.clientId]) : null,
      value.state === 'registered' ? value.definition!.credentialId : null, value.operationId);
  }
  function creator(op: EnrollmentOperation, now: number) {
    const record = catalog.get(op.creatorCredentialId);
    if (!record || record.use !== 'agent' || record.revokedAt !== null || record.expiresAt <= now || op.creatorExpiresAt <= now
      || !record.capabilities.includes('bridge:manage') || !(record.bridgeIds.includes('*') || record.bridgeIds.includes(op.bridgeId))
      || credentialPrincipalId(record.owner) !== credentialPrincipalId(op.owner)) throw new EnrollmentError(403, 'creator_no_longer_authorized', op.operationId);
  }
  function definition(op: EnrollmentOperation, input: CredentialDefinition) {
    const value = CredentialDefinitionSchema.parse(input);
    if (value.use !== 'connector' || value.capabilities.length !== 1 || value.capabilities[0] !== 'connector:connect'
      || value.bridgeIds.length !== 1 || value.bridgeIds[0] !== op.bridgeId || credentialPrincipalId(value.owner) !== credentialPrincipalId(op.owner)
      || (op.grantExpiresAt !== null && value.expiresAt > op.grantExpiresAt) || !op.client || value.issuer !== op.client.issuer) throw new EnrollmentError(409, 'invalid_enrollment_policy', op.operationId);
    return value;
  }
  return {
    begin(input, now) {
      const seed = EnrollmentSeedSchema.parse(input);
      const record: EnrollmentOperation = { ...seed, state: 'provisioning', client: null, definition: null, tokenIat: 0, retiringCredentialIds: [], issuerCleanup: 'unknown' };
      return db.transaction(() => {
        creator(record, now);
        try { db.query('INSERT INTO enrollments (id,token_hash,connector_id,state,record) VALUES (?,?,?,?,?)')
          .run(seed.operationId, seed.tokenHash, seed.connectorId, record.state, JSON.stringify(record)); }
        catch (error) {
          if (error && typeof error === 'object' && 'code' in error && String(error.code).startsWith('SQLITE_CONSTRAINT')) throw new EnrollmentError(409, 'enrollment_slot_or_request_exists', seed.operationId);
          throw error;
        }
        return record;
      }).immediate();
    },
    get,
    recent(bridgeId) { return recent.all(bridgeId).map(row => decode(row)!); },
    byToken(token) { return decode(byHash.get(enrollmentHash(token))); },
    byClient(issuer, clientId) { return decode(byClient.get(JSON.stringify([issuer, clientId]))); },
    byCredential(credentialId) { return decode(byCredential.get(credentialId)); },
    attachClient(id, input) {
      db.transaction(() => { const op = required(id), client = IssuerClientSchema.parse(input);
        if (op.client && JSON.stringify(op.client) !== JSON.stringify(client)) throw new EnrollmentError(409, 'issuer_client_changed', id);
        op.client = client; persist(op);
      }).immediate();
    },
    issued(id, input, tokenIat) {
      db.transaction(() => { const op = required(id);
        if (op.state !== 'provisioning') throw new EnrollmentError(409, 'enrollment_not_provisioning', id);
        const value = definition(op, input);
        if (value.credentialId !== op.credentialId) throw new EnrollmentError(409, 'credential_id_changed', id);
        op.definition = value; op.tokenIat = z.number().int().nonnegative().parse(tokenIat);
        op.expiresAt = Math.min(op.expiresAt, value.expiresAt); op.state = 'issued'; persist(op);
      }).immediate();
    },
    fail(id, state) { db.transaction(() => { const op = required(id); if (op.state === 'provisioning') { op.state = state; persist(op); } }).immediate(); },
    redeem(token, now) {
      return db.transaction(() => { const op = decode(byHash.get(enrollmentHash(token)));
        if (!op) throw new EnrollmentError(401, 'invalid_enrollment_token');
        if (op.state !== 'issued') throw new EnrollmentError(409, 'enrollment_already_used', op.operationId);
        if (op.expiresAt <= now || !op.definition || op.definition.expiresAt <= now) throw new EnrollmentError(410, 'enrollment_expired', op.operationId);
        creator(op, now); const record = catalog.register(definition(op, op.definition));
        op.state = 'registered'; persist(op); return record;
      }).immediate();
    },
    rotate(id, input, tokenIat, now) {
      return db.transaction(() => { const op = required(id);
        if (op.state !== 'registered' || (op.grantExpiresAt !== null && op.grantExpiresAt <= now) || !op.definition) throw new EnrollmentError(403, 'connector_grant_inactive', id);
        const previous = catalog.get(op.definition.credentialId), value = definition(op, input);
        if (!previous || previous.revokedAt !== null || value.subject !== previous.subject || value.audience !== previous.audience || tokenIat < op.tokenIat)
          throw new EnrollmentError(403, 'connector_grant_revoked_or_stale', id);
        const existing = catalog.lookup(value.issuer, value.subject, value.tokenId);
        if (existing) {
          if (existing.credentialId !== previous.credentialId || existing.revokedAt !== null) throw new EnrollmentError(403, 'token_cannot_be_reused', id);
          return { record: existing, previousId: null };
        }
        const record = catalog.register(value), stale: string[] = [], keep: string[] = [];
        for (const retired of op.retiringCredentialIds) {
          const existing = catalog.get(retired);
          if (!existing || existing.revokedAt !== null) continue;
          if (existing.expiresAt + RETIRE_GRACE_MS <= now) { catalog.revoke(retired); stale.push(retired); } else keep.push(retired);
        }
        op.retiringCredentialIds = [...keep, previous.credentialId].slice(-4); op.definition = value; op.tokenIat = tokenIat; persist(op); return { record, previousId: stale[0] ?? null };
      }).immediate();
    },
    extend(id, grantExpiresAt) {
      return db.transaction(() => { const op = required(id);
        if (op.state !== 'registered' || !op.definition) throw new EnrollmentError(409, 'enrollment_not_registered', id);
        op.grantExpiresAt = grantExpiresAt === null ? null : z.number().int().positive().parse(grantExpiresAt); persist(op); return op;
      }).immediate();
    },
    revoke(id) {
      return db.transaction(() => { const op = required(id);
        for (const credentialId of [op.definition?.credentialId, ...op.retiringCredentialIds]) { const existing = credentialId ? catalog.get(credentialId) : null; if (existing && existing.revokedAt === null) catalog.revoke(existing.credentialId); }
        op.state = 'revoked'; persist(op); return op;
      }).immediate();
    },
    cleaned(id) { db.transaction(() => { const op = required(id); op.issuerCleanup = 'deleted'; persist(op); }).immediate(); },
  };
}
