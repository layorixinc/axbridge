import type { Database } from 'bun:sqlite';
import * as z from 'zod/v4';
import { isBridgeId } from '../bridge/model';
import { credentialPrincipalId } from '../identity/records';
import type { BridgeMembership } from '../bridge/policy';

export interface BridgeMember { readonly bridgeId: string; readonly principalId: string; readonly email: string; readonly createdAt: number; readonly revokedAt: number | null }
export interface MemberStore extends BridgeMembership {
  add(bridgeId: string, identity: { issuer: string; subject: string }, email: string): BridgeMember;
  list(bridgeId: string): BridgeMember[];
  /** Active bridge memberships of a principal, in creation order. */
  bridgesOf(principalId: string): string[];
  /** Every membership across bridges (owner console listing). */
  listAll(): BridgeMember[];
  /** Marks the membership revoked and revokes every agent credential of that principal (its remaining memberships re-authorize). Returns the revoked credential IDs. */
  revoke(bridgeId: string, principalId: string): string[];
}
const rowSchema = z.object({ bridgeId: z.string(), principalId: z.string(), email: z.string(), createdAt: z.number(), revokedAt: z.number().nullable() }).strict();
const bridge = z.string().refine(isBridgeId), email = z.email().max(254).toLowerCase(), principal = z.string().min(1).max(1024);

/** Membership is host policy metadata: no passwords, tokens or application context are stored here. */
export function createMemberStore(db: Database, guard: () => void): MemberStore {
  const columns = 'bridge_id AS bridgeId, principal_id AS principalId, email, created_at AS createdAt, revoked_at AS revokedAt';
  const active = db.query<{ one: number }, [string, string]>('SELECT 1 AS one FROM bridge_members WHERE bridge_id=? AND principal_id=? AND revoked_at IS NULL');
  const insert = db.query<unknown, [string, string, string, number]>(`INSERT INTO bridge_members(bridge_id,principal_id,email,created_at) VALUES (?,?,?,?) RETURNING ${columns}`);
  const byBridge = db.query<unknown, [string]>(`SELECT ${columns} FROM bridge_members WHERE bridge_id=? ORDER BY created_at, principal_id`);
  const byPrincipal = db.query<{ bridgeId: string }, [string]>('SELECT bridge_id AS bridgeId FROM bridge_members WHERE principal_id=? AND revoked_at IS NULL ORDER BY created_at');
  const all = db.query<unknown, []>(`SELECT ${columns} FROM bridge_members ORDER BY bridge_id, created_at, principal_id`);
  const revokeMember = db.query('UPDATE bridge_members SET revoked_at=COALESCE(revoked_at,?) WHERE bridge_id=? AND principal_id=?');
  const credentialsFor = db.query<{ credentialId: string }, [string, string]>(`SELECT credential_id AS credentialId FROM credentials
    WHERE purpose='agent' AND revoked_at IS NULL AND owner_issuer=? AND owner_subject=?`);
  const revokeCredential = db.query('UPDATE credentials SET revoked_at=COALESCE(revoked_at,?) WHERE credential_id=?');
  const decode = (value: unknown): BridgeMember => { try { return rowSchema.parse(value); } catch { throw new Error('Invalid persisted membership'); } };
  return {
    add(bridgeId, identity, address) {
      guard(); const id = bridge.parse(bridgeId), principalId = credentialPrincipalId(identity);
      return decode(insert.get(id, principalId, email.parse(address), Date.now()));
    },
    list(bridgeId) { guard(); return byBridge.all(bridge.parse(bridgeId)).map(decode); },
    bridgesOf(principalId) { guard(); return byPrincipal.all(principal.parse(principalId)).map(row => row.bridgeId); },
    listAll() { guard(); return all.all().map(decode); },
    isMember(bridgeId, principalId) { guard(); return Boolean(active.get(bridge.parse(bridgeId), principal.parse(principalId))); },
    revoke(bridgeId, principalId) {
      guard(); const id = bridge.parse(bridgeId), key = principal.parse(principalId);
      return db.transaction(() => {
        const now = Date.now(); revokeMember.run(now, id, key);
        let identity: [string, string]; try { identity = z.tuple([z.string(), z.string()]).parse(JSON.parse(key)); } catch { return []; }
        const revoked = credentialsFor.all(identity[0], identity[1]).map(row => row.credentialId);
        for (const credentialId of revoked) revokeCredential.run(now, credentialId);
        return revoked;
      }).immediate();
    },
  };
}
