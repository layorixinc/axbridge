import { afterEach, expect, test } from 'bun:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { openCredentialStore } from '../src/storage/credential-store';
import { createCredentialAuthority } from '../src/identity/authority';
import { credentialPrincipalId } from '../src/identity/records';

const cleanup: Array<() => void | Promise<void>> = [];
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close(); });

async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-api-key-test-')); cleanup.push(() => rm(root, { recursive: true, force: true }));
  const store = openCredentialStore(join(root, 'credentials.sqlite'), { keyIssuer: 'https://host.example/keys' }); cleanup.push(() => store.close());
  const owner = { issuer: 'https://host.example/auth', subject: 'owner-subject' };
  const authority = createCredentialAuthority({ store, trust: [{ use: 'agent', issuer: 'https://host.example/auth', audience: 'https://host.example/mcp', jwksUrl: 'https://host.example/auth/jwks', algorithms: ['RS256'] }], keyIssuer: 'https://host.example/keys', ownerBridges: () => ['alpha', 'beta'] });
  cleanup.push(() => authority.close());
  return { store, authority, owner };
}

test('an owner-issued API key verifies as an agent credential, honours scope and expiry, and revocation ends live leases', async () => {
  const f = await fixture();
  const issued = f.store.apiKeys.issue({ name: 'inspector', owner: f.owner, bridgeIds: ['*'], ttlMs: 60_000 });
  expect(issued.secret).toMatch(/^axk_[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{32,}$/);
  expect(issued.keyId).toBe(issued.secret.slice(4).split('.')[0]);
  // Metadata never includes the secret or its hash.
  const listed = f.store.apiKeys.list(credentialPrincipalId(f.owner));
  expect(listed.map(k => ({ keyId: k.keyId, name: k.name, bridgeIds: k.bridgeIds, revoked: k.revokedAt !== null }))).toEqual([{ keyId: issued.keyId, name: 'inspector', bridgeIds: ['*'], revoked: false }]);
  expect(JSON.stringify(listed)).not.toContain(issued.secret.split('.')[1]);
  const lease = await f.authority.verify({ use: 'agent', authorization: 'Bearer ' + issued.secret });
  expect(lease).not.toBeNull();
  expect({ principal: lease!.principal.id, use: lease!.use, capabilities: lease!.capabilities, bridgeIds: lease!.bridgeIds })
    .toEqual({ principal: credentialPrincipalId(f.owner), use: 'agent', capabilities: ['bridge:access'], bridgeIds: ['alpha', 'beta'] });
  expect(f.store.apiKeys.list(credentialPrincipalId(f.owner))[0]!.lastUsedAt).not.toBeNull();
  // Wrong secret, wrong id, connector use, and malformed shapes are refused without touching leases.
  for (const bad of [issued.secret.slice(0, -1) + 'x', 'axk_' + issued.keyId + '.' + 'a'.repeat(43), 'axk_unknown.' + 'a'.repeat(43), 'axk_', 'axk_' + issued.keyId, issued.secret + '.extra'])
    expect(await f.authority.verify({ use: 'agent', authorization: 'Bearer ' + bad })).toBeNull();
  expect(await f.authority.verify({ use: 'connector', token: issued.secret })).toBeNull();
  // Explicit bridge scope resolves to that list only.
  const scoped = f.store.apiKeys.issue({ name: 'beta only', owner: f.owner, bridgeIds: ['beta'], ttlMs: 60_000 });
  expect((await f.authority.verify({ use: 'agent', authorization: 'Bearer ' + scoped.secret }))?.bridgeIds).toEqual(['beta']);
  // Revocation is durable and synchronous for live leases.
  f.store.apiKeys.revoke(credentialPrincipalId(f.owner), issued.keyId); f.authority.recheck();
  expect(lease!.revoked.aborted).toBe(true);
  expect(await f.authority.verify({ use: 'agent', authorization: 'Bearer ' + issued.secret })).toBeNull();
  expect(f.store.apiKeys.list(credentialPrincipalId(f.owner)).find(k => k.keyId === issued.keyId)!.revokedAt).not.toBeNull();
  // A different principal cannot revoke or see the key.
  expect(f.store.apiKeys.list(credentialPrincipalId({ issuer: f.owner.issuer, subject: 'someone-else' }))).toEqual([]);
  expect(() => f.store.apiKeys.revoke(credentialPrincipalId({ issuer: f.owner.issuer, subject: 'someone-else' }), scoped.keyId)).toThrow();
  // Expiry is enforced.
  const short = f.store.apiKeys.issue({ name: 'short', owner: f.owner, bridgeIds: ['alpha'], ttlMs: 1 });
  await Bun.sleep(5);
  expect(await f.authority.verify({ use: 'agent', authorization: 'Bearer ' + short.secret })).toBeNull();
  // Limits: ttl bounds, name bounds, bad bridge ids.
  expect(() => f.store.apiKeys.issue({ name: 'x', owner: f.owner, bridgeIds: ['alpha'], ttlMs: 0 })).toThrow();
  expect(() => f.store.apiKeys.issue({ name: 'x', owner: f.owner, bridgeIds: ['alpha'], ttlMs: 366 * 86_400_000 })).toThrow();
  expect(() => f.store.apiKeys.issue({ name: '', owner: f.owner, bridgeIds: ['alpha'], ttlMs: 1000 })).toThrow();
  expect(() => f.store.apiKeys.issue({ name: 'x', owner: f.owner, bridgeIds: ['Not Valid'], ttlMs: 1000 })).toThrow();
});

test('a key issued without expiry reports no expiry, verifies, and still ends on revocation', async () => {
  const f = await fixture();
  const issued = f.store.apiKeys.issue({ name: 'forever', owner: f.owner, bridgeIds: ['alpha'], ttlMs: null });
  expect(issued.expiresAt).toBeNull();
  expect(f.store.apiKeys.list(credentialPrincipalId(f.owner))[0]!.expiresAt).toBeNull();
  const lease = await f.authority.verify({ use: 'agent', authorization: 'Bearer ' + issued.secret });
  expect(lease?.bridgeIds).toEqual(['alpha']);
  f.store.apiKeys.revoke(credentialPrincipalId(f.owner), issued.keyId); f.authority.recheck();
  expect(lease!.revoked.aborted).toBe(true);
  expect(await f.authority.verify({ use: 'agent', authorization: 'Bearer ' + issued.secret })).toBeNull();
});
