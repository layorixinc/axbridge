import type { Database } from 'bun:sqlite';
import * as z from 'zod/v4';
import { CredentialDefinitionSchema, type CredentialCatalog, type CredentialDefinition, type CredentialRecord } from '../identity/records';

export interface HostedGrantStore {
  register(clientId: string, definition: CredentialDefinition): CredentialRecord;
  revoke(clientId: string): void;
  isRevoked(clientId: string): boolean;
}

/** Client revocation and credential association share the credential database transaction. No token bytes are stored. */
export function createHostedGrantStore(db: Database, catalog: CredentialCatalog, guard: () => void): HostedGrantStore {
  const id = z.string().min(1).max(512);
  const client = db.query<{ revokedAt: number | null }, [string]>('SELECT revoked_at AS revokedAt FROM hosted_clients WHERE client_id=?');
  const create = db.query('INSERT OR IGNORE INTO hosted_clients(client_id) VALUES (?)');
  const associate = db.query('INSERT INTO hosted_credentials(client_id,credential_id) VALUES (?,?)');
  const revoke = db.query('UPDATE hosted_clients SET revoked_at=COALESCE(revoked_at,?) WHERE client_id=?');
  const revokeCredentials = db.query(`UPDATE credentials SET revoked_at=COALESCE(revoked_at,?)
    WHERE credential_id IN (SELECT credential_id FROM hosted_credentials WHERE client_id=?)`);
  return {
    register(clientId, input) {
      guard(); const key = id.parse(clientId), value = CredentialDefinitionSchema.parse(input);
      if (value.use !== 'agent' || value.capabilities.length !== 1 || value.capabilities[0] !== 'bridge:access' || value.bridgeIds.length !== 1)
        throw new Error('Hosted credentials require one read/write bridge access policy');
      return db.transaction(() => {
        create.run(key);
        if (client.get(key)?.revokedAt !== null) throw new Error('Hosted client access revoked');
        const record = catalog.register(value); associate.run(key, record.credentialId); return record;
      }).immediate();
    },
    revoke(clientId) {
      guard(); const key = id.parse(clientId);
      db.transaction(() => { create.run(key); const now = Date.now(); revoke.run(now, key); revokeCredentials.run(now, key); }).immediate();
    },
    isRevoked(clientId) { guard(); const row = client.get(id.parse(clientId)); return row ? row.revokedAt !== null : false; },
  };
}
