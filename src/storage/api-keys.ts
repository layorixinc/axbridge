import type { Database } from 'bun:sqlite';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import * as z from 'zod/v4';
import { isBridgeId } from '../bridge/model';
import { credentialPrincipalId, type CredentialCatalog, type CredentialRecord } from '../identity/records';

export const API_KEY_MAX_TTL_MS = 365 * 86_400_000;
/** Stored expiry of a key issued without one: the latest instant a JS Date can hold. Reported to callers as null; revocation still ends it. */
export const API_KEY_NO_EXPIRY = 8_640_000_000_000_000;
const reportedExpiry = (expiresAt: number) => expiresAt === API_KEY_NO_EXPIRY ? null : expiresAt;
const nameSchema = z.string().trim().min(1).max(64);
const issueSchema = z.object({
  name: nameSchema, owner: z.object({ issuer: z.string(), subject: z.string() }).strict(),
  bridgeIds: z.array(z.string().refine(value => value === '*' || isBridgeId(value))).min(1).max(128),
  /** null issues a key without expiry. */
  ttlMs: z.number().int().positive().max(API_KEY_MAX_TTL_MS).nullable(),
}).strict();
export interface ApiKeyMetadata {
  readonly keyId: string; readonly name: string; readonly bridgeIds: readonly string[];
  readonly createdAt: number; readonly expiresAt: number | null; readonly lastUsedAt: number | null; readonly revokedAt: number | null;
}
export interface ApiKeyStore {
  /** Returns the only copy of the secret; it is hashed at rest and never readable again. */
  issue(input: z.input<typeof issueSchema>): { keyId: string; secret: string; expiresAt: number | null };
  list(principalId: string): ApiKeyMetadata[];
  /** Owner-scoped: a principal can revoke only its own keys. */
  revoke(principalId: string, keyId: string): void;
  /** Constant-time secret check; returns the credential record for the ordinary verification path or null. */
  authenticate(keyId: string, secret: string): CredentialRecord | null;
}

const encode = (bytes: Buffer) => bytes.toString('base64url');
const digest = (secret: string) => createHash('sha256').update(secret).digest();

/** Keys are credential records (issuer = keyIssuer) with a hashed secret beside them; revocation shares the credentials table. */
export function createApiKeyStore(db: Database, catalog: CredentialCatalog, keyIssuer: string, guard: () => void): ApiKeyStore {
  const insert = db.query('INSERT INTO api_keys(key_id,credential_id,principal_id,name,secret_sha256,created_at) VALUES (?,?,?,?,?,?)');
  const byPrincipal = db.query<{ keyId: string; credentialId: string; name: string; createdAt: number; lastUsedAt: number | null }, [string]>(
    'SELECT key_id AS keyId, credential_id AS credentialId, name, created_at AS createdAt, last_used_at AS lastUsedAt FROM api_keys WHERE principal_id=? ORDER BY created_at DESC, key_id ASC');
  const byKey = db.query<{ credentialId: string; principalId: string; secret: Uint8Array }, [string]>('SELECT credential_id AS credentialId, principal_id AS principalId, secret_sha256 AS secret FROM api_keys WHERE key_id=?');
  const touch = db.query('UPDATE api_keys SET last_used_at=? WHERE key_id=?');
  const keyId = z.string().regex(/^[A-Za-z0-9_-]{16,32}$/);
  return {
    issue(input) {
      guard();
      const value = issueSchema.parse(input), id = encode(randomBytes(12)), secretPart = encode(randomBytes(32)), secret = `axk_${id}.${secretPart}`;
      const now = Date.now(), expiresAt = value.ttlMs === null ? API_KEY_NO_EXPIRY : now + value.ttlMs, principalId = credentialPrincipalId(value.owner);
      db.transaction(() => {
        const record = catalog.register({ credentialId: 'apikey-' + id, issuer: keyIssuer, subject: value.owner.subject, tokenId: id, owner: value.owner,
          use: 'agent', audience: keyIssuer, capabilities: ['bridge:access'], bridgeIds: value.bridgeIds, expiresAt });
        insert.run(id, record.credentialId, principalId, value.name, digest(secret), now);
      }).immediate();
      return { keyId: id, secret, expiresAt: reportedExpiry(expiresAt) };
    },
    list(principalId) {
      guard();
      return byPrincipal.all(z.string().min(1).parse(principalId)).flatMap(row => {
        const record = catalog.get(row.credentialId); if (!record) return [];
        return [{ keyId: row.keyId, name: row.name, bridgeIds: record.bridgeIds, createdAt: row.createdAt, expiresAt: reportedExpiry(record.expiresAt), lastUsedAt: row.lastUsedAt, revokedAt: record.revokedAt }];
      });
    },
    revoke(principalId, id) {
      guard();
      const row = byKey.get(keyId.parse(id));
      if (!row || row.principalId !== principalId) throw new Error('Unknown API key');
      catalog.revoke(row.credentialId);
    },
    authenticate(id, secret) {
      guard();
      if (!keyId.safeParse(id).success || typeof secret !== 'string' || secret.length < 16 || secret.length > 256) return null;
      const row = byKey.get(id); if (!row) return null;
      const presented = digest(`axk_${id}.${secret}`), stored = Buffer.from(row.secret);
      if (stored.length !== presented.length || !timingSafeEqual(stored, presented)) return null;
      const record = catalog.get(row.credentialId); if (!record || record.revokedAt !== null || record.expiresAt <= Date.now()) return record;
      touch.run(Date.now(), id);
      return record;
    },
  };
}
