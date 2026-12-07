import { Database } from 'bun:sqlite';
import { privateSqliteSync } from '../secrets/vault-files';
import * as z from 'zod/v4';
import { CredentialDefinitionSchema, CredentialRecordSchema, type CredentialCatalog, type CredentialRecord } from '../identity/records';
import type { EnrollmentRepository } from '../connector/enrollment-records';
import { createEnrollmentRepository } from './enrollments';
import { createHostedGrantStore, type HostedGrantStore } from './hosted-grants';
import { createMemberStore, type MemberStore } from './members';
import { createApiKeyStore, type ApiKeyStore } from './api-keys';

export interface CredentialStore extends CredentialCatalog { readonly enrollments: EnrollmentRepository; readonly hosted: HostedGrantStore; readonly members: MemberStore; readonly apiKeys: ApiKeyStore }

const APPLICATION_ID = 0x41584352; // AXCR; independent from host metadata and vault locks.
const columns = `credential_id AS credentialId, issuer, subject, token_id AS tokenId,
  owner_issuer AS ownerIssuer, owner_subject AS ownerSubject, purpose AS use, audience,
  capabilities, bridge_ids AS bridgeIds, expires_at AS expiresAt, revoked_at AS revokedAt`;
const rowSchema = z.object({ credentialId: z.string(), issuer: z.string(), subject: z.string(), tokenId: z.string(),
  ownerIssuer: z.string(), ownerSubject: z.string(), use: z.string(), audience: z.string(), capabilities: z.string(),
  bridgeIds: z.string(), expiresAt: z.number(), revokedAt: z.number().nullable() }).strict();
function decode(value: unknown): CredentialRecord | null {
  if (value === null) return null;
  try {
    const row = rowSchema.parse(value);
    return CredentialRecordSchema.parse({ credentialId: row.credentialId, issuer: row.issuer, subject: row.subject,
      tokenId: row.tokenId, owner: { issuer: row.ownerIssuer, subject: row.ownerSubject }, use: row.use, audience: row.audience,
      capabilities: JSON.parse(row.capabilities), bridgeIds: JSON.parse(row.bridgeIds), expiresAt: row.expiresAt, revokedAt: row.revokedAt });
  } catch { throw new Error('Invalid persisted credential metadata'); }
}

/** No bearer tokens, passwords, signing keys or mutable grant updates are stored here. */
export function openCredentialStore(path: string, options: { keyIssuer?: string } = {}): CredentialStore {
  if (!path.trim() || path === ':memory:' || path.startsWith('file:')) throw new TypeError('A filesystem credential database path is required');
  privateSqliteSync(path);
  const db = new Database(path, { strict: true });
  try {
    db.run('PRAGMA busy_timeout = 5000');
    db.transaction(() => {
      const version = db.query<{ user_version: number }, []>('PRAGMA user_version').get()!.user_version;
      const application = db.query<{ application_id: number }, []>('PRAGMA application_id').get()!.application_id;
      if (version === 0 && application === 0) {
        if (db.query("SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' LIMIT 1").get()) throw new Error('Refusing an unrelated nonempty database');
        db.run(`CREATE TABLE credentials (
          credential_id TEXT PRIMARY KEY NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL, token_id TEXT NOT NULL,
          owner_issuer TEXT NOT NULL, owner_subject TEXT NOT NULL, purpose TEXT NOT NULL CHECK(purpose IN ('agent','connector')),
          audience TEXT NOT NULL, capabilities TEXT NOT NULL, bridge_ids TEXT NOT NULL,
          expires_at INTEGER NOT NULL CHECK(expires_at BETWEEN 1 AND 9007199254740991),
          revoked_at INTEGER CHECK(revoked_at IS NULL OR revoked_at BETWEEN 1 AND 9007199254740991),
          UNIQUE(issuer,subject,token_id)
        ) STRICT; PRAGMA application_id = ${APPLICATION_ID}; PRAGMA user_version = 1;`);
      } else if (![1, 2, 3, 4, 5].includes(version) || application !== APPLICATION_ID) throw new Error('Unsupported credential database identity/version');
      if (version < 2) {
        db.run(`CREATE TABLE enrollments (
          id TEXT PRIMARY KEY NOT NULL, token_hash TEXT UNIQUE NOT NULL, connector_id TEXT NOT NULL,
          state TEXT NOT NULL, record TEXT NOT NULL, client_key TEXT UNIQUE, current_credential_id TEXT
        ) STRICT;
        CREATE UNIQUE INDEX enrollment_active_slot ON enrollments(connector_id)
          WHERE state IN ('provisioning','issued','registered','indeterminate');
        CREATE INDEX enrollment_current_credential ON enrollments(current_credential_id);
        PRAGMA user_version=2;`);
      }
      if (version < 3) db.run(`CREATE TABLE hosted_clients (
        client_id TEXT PRIMARY KEY NOT NULL, revoked_at INTEGER
      ) STRICT;
      CREATE TABLE hosted_credentials (
        credential_id TEXT PRIMARY KEY NOT NULL REFERENCES credentials(credential_id),
        client_id TEXT NOT NULL REFERENCES hosted_clients(client_id)
      ) STRICT;
      CREATE INDEX hosted_credentials_client ON hosted_credentials(client_id);
      PRAGMA user_version=3;`);
      if (version < 4) db.run(`CREATE TABLE bridge_members (
        bridge_id TEXT NOT NULL, principal_id TEXT NOT NULL, email TEXT NOT NULL,
        created_at INTEGER NOT NULL, revoked_at INTEGER, PRIMARY KEY(bridge_id, principal_id)
      ) STRICT;
      PRAGMA user_version=4;`);
      if (version < 5) db.run(`CREATE TABLE api_keys (
        key_id TEXT PRIMARY KEY, credential_id TEXT NOT NULL UNIQUE REFERENCES credentials(credential_id), principal_id TEXT NOT NULL,
        name TEXT NOT NULL, secret_sha256 BLOB NOT NULL, created_at INTEGER NOT NULL, last_used_at INTEGER
      ) STRICT; CREATE INDEX api_keys_principal ON api_keys(principal_id);
      PRAGMA user_version=5;`);
    }).immediate();
    const mode = db.query<{ journal_mode: string }, []>('PRAGMA journal_mode = WAL').get();
    if (mode?.journal_mode !== 'wal') throw new Error('Credential store requires WAL');
    db.run('PRAGMA synchronous = FULL');
    const byId = db.query<unknown, [string]>(`SELECT ${columns} FROM credentials WHERE credential_id=?`);
    const byToken = db.query<unknown, [string, string, string]>(`SELECT ${columns} FROM credentials WHERE issuer=? AND subject=? AND token_id=?`);
    const insert = db.query<unknown, [string, string, string, string, string, string, string, string, string, string, number]>(
      `INSERT INTO credentials (credential_id,issuer,subject,token_id,owner_issuer,owner_subject,purpose,audience,capabilities,bridge_ids,expires_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?) RETURNING ${columns}`);
    const revoke = db.query<unknown, [number, string]>(`UPDATE credentials SET revoked_at=COALESCE(revoked_at,?) WHERE credential_id=? RETURNING ${columns}`);
    let closed = false;
    const guard = () => { if (closed) throw new Error('Credential store is closed'); };
    const id = z.string().min(1).max(256);
    const catalog: CredentialCatalog = {
      register(input) {
        guard(); const value = CredentialDefinitionSchema.parse(input);
        return decode(insert.get(value.credentialId, value.issuer, value.subject, value.tokenId, value.owner.issuer, value.owner.subject,
          value.use, value.audience, JSON.stringify(value.capabilities), JSON.stringify(value.bridgeIds), value.expiresAt))!;
      },
      get(credentialId) { guard(); return decode(byId.get(id.parse(credentialId))); },
      lookup(issuer, subject, tokenId) { guard(); return decode(byToken.get(issuer, subject, tokenId)); },
      revoke(credentialId) { guard(); return decode(revoke.get(Date.now(), id.parse(credentialId))); },
      close() { if (!closed) { closed = true; db.close(true); } },
    };
    return Object.assign(catalog, { enrollments: createEnrollmentRepository(db, catalog), hosted: createHostedGrantStore(db, catalog, guard), members: createMemberStore(db, guard),
      apiKeys: createApiKeyStore(db, catalog, options.keyIssuer ?? 'https://axbridge.invalid/keys', guard) });
  } catch (error) { db.close(true); throw error; }
}
