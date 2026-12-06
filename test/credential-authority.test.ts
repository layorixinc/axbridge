import { afterEach, expect, test } from 'bun:test';
import { Database } from 'bun:sqlite';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { openCredentialStore } from '../src/storage/credential-store';
import { createCredentialAuthority } from '../src/identity/authority';
import { credentialPrincipalId, type CredentialDefinition } from '../src/identity/records';

const keys = await generateKeyPair('RS256');
const otherKeys = await generateKeyPair('RS256');
const jwk = { ...await exportJWK(keys.publicKey), kid: 'fixture-key', alg: 'RS256', use: 'sig' };
const cleanup: Array<() => void | Promise<void>> = [];
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close(); });
async function fixture(options: { maxLeases?: number; maxPending?: number; gate?: Promise<void>; jwks?: 'redirect' | 'oversize' } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-credential-test-')); cleanup.push(() => rm(root, { recursive: true, force: true }));
  const requested = Promise.withResolvers<void>(); let contacts = 0;
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(request) {
    contacts++; requested.resolve(); await options.gate;
    if (options.jwks === 'redirect') return Response.redirect(new URL('/untrusted-target', request.url));
    if (options.jwks === 'oversize') return new Response('x'.repeat(65537));
    if (new URL(request.url).pathname !== '/jwks') return new Response(null, { status: 404 });
    return Response.json({ keys: [jwk] });
  } }); cleanup.push(async () => { await server.stop(true); });
  const issuer = `http://127.0.0.1:${server.port}`, path = join(root, 'credentials.sqlite');
  const store = openCredentialStore(path); cleanup.push(() => store.close());
  const trust = [
    { use: 'agent' as const, issuer, audience: 'urn:axbridge:agent', jwksUrl: issuer + '/jwks', algorithms: ['RS256' as const] },
    { use: 'connector' as const, issuer, audience: 'urn:axbridge:connector', jwksUrl: issuer + '/jwks', algorithms: ['RS256' as const] },
  ];
  const authority = createCredentialAuthority({ store, trust, allowLoopbackHttp: true, sweepIntervalMs: 20,
    maxLeases: options.maxLeases ?? 16, maxPendingVerifications: options.maxPending ?? 8 }); cleanup.push(() => authority.close());
  const owner = { issuer: 'https://owner.example', subject: 'owner-a' };
  const definition = (extra: Partial<CredentialDefinition> = {}): CredentialDefinition => ({
    credentialId: 'host-assigned-a', issuer, subject: 'service-a', tokenId: 'issuer-token-a', owner,
    use: 'agent', audience: 'urn:axbridge:agent', capabilities: ['bridge:access', 'bridge:manage'], bridgeIds: ['alpha'],
    expiresAt: Date.now() + 60_000, ...extra,
  });
  const mint = async (extra: Record<string, unknown> = {}, header: Record<string, unknown> = {}, wrongKey = false) => new SignJWT({
    iss: issuer, sub: 'service-a', jti: 'issuer-token-a', aud: 'urn:axbridge:agent', iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 60, scope: 'bridge:access bridge:manage', ...extra,
  }).setProtectedHeader({ alg: 'RS256', kid: jwk.kid, typ: 'at+jwt', ...header }).sign(wrongKey ? otherKeys.privateKey : keys.privateKey);
  const verify = (token: string) => authority.verify({ use: 'agent', authorization: `Bearer ${token}` });
  return { root, path, issuer, owner, store, authority, trust, definition, mint, verify, requested, contacts: () => contacts };
}
async function abort(signal: AbortSignal) {
  if (signal.aborted) return;
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Revocation signal deadline')), 3000);
    signal.addEventListener('abort', () => { clearTimeout(timer); resolve(); }, { once: true });
  });
}

test('catalog persists immutable identity/policy, rejects reuse and preserves revocation across reopen', async () => {
  const f = await fixture(); const input = f.definition(); f.store.register(input);
  input.bridgeIds.push('beta');
  expect(f.store.get('host-assigned-a')?.bridgeIds).toEqual(['alpha']);
  expect(() => f.store.register(f.definition({ owner: { ...f.owner, subject: 'other' } }))).toThrow();
  expect(() => f.store.register(f.definition({ credentialId: 'different-id' }))).toThrow();
  const revoked = f.store.revoke('host-assigned-a');
  expect(revoked?.revokedAt).not.toBeNull();
  expect(f.store.revoke('host-assigned-a')?.revokedAt).toBe(revoked?.revokedAt);
  f.authority.close(); f.store.close();
  const reopened = openCredentialStore(f.path); cleanup.push(() => reopened.close());
  expect(reopened.get('host-assigned-a')?.revokedAt).toBe(revoked?.revokedAt);
  expect(() => reopened.register(f.definition({ credentialId: 'reused-token' }))).toThrow();
  expect(reopened.lookup(f.issuer, 'service-a', 'issuer-token-a')?.credentialId).toBe('host-assigned-a');
});

test('catalog refuses invalid purpose/scopes and unrelated, future or corrupt databases', async () => {
  const f = await fixture();
  expect(() => f.store.register(f.definition({ use: 'connector' }))).toThrow();
  expect(() => f.store.register(f.definition({ bridgeIds: ['*', 'alpha'] }))).toThrow(); // the marker stands alone
  expect(() => f.store.register(f.definition({ use: 'connector', capabilities: ['connector:connect'], bridgeIds: ['*'] }))).toThrow(); // connectors are always bridge-specific
  expect(() => f.store.register(f.definition({ capabilities: ['bridge:access', 'bridge:access'] }))).toThrow();
  expect(() => openCredentialStore(':memory:')).toThrow();
  const unrelated = join(f.root, 'unrelated.sqlite'), db = new Database(unrelated);
  db.run('CREATE TABLE private_data (value TEXT)'); db.close();
  await expect(Promise.resolve().then(() => openCredentialStore(unrelated))).rejects.toThrow();
  const before = await readFile(unrelated);
  expect(() => openCredentialStore(unrelated)).toThrow(); expect(await readFile(unrelated)).toEqual(before);
  const future = join(f.root, 'future.sqlite'), newer = new Database(future); newer.run('PRAGMA user_version=99'); newer.close();
  expect(() => openCredentialStore(future)).toThrow();
  const corrupt = join(f.root, 'corrupt.sqlite'), marker = Buffer.from('not-a-sqlite-credential-database');
  await writeFile(corrupt, marker);
  expect(() => openCredentialStore(corrupt)).toThrow(); expect(await readFile(corrupt)).toEqual(marker);
});

test('verified identity uses host policy, token scopes only narrow it and signals are reused', async () => {
  const f = await fixture(); f.store.register(f.definition());
  const token = await f.mint({ owner: 'attacker', bridgeIds: ['beta'], scope: 'bridge:access connector:connect' }, { jku: f.issuer + '/not-pinned' });
  const first = await f.verify(token), second = await f.verify(token);
  expect(first?.credentialId).toBe('host-assigned-a');
  expect(first?.principal.id).toBe(credentialPrincipalId(f.owner));
  expect(first?.bridgeIds).toEqual(['alpha']); expect(first?.capabilities).toEqual(['bridge:access']);
  expect(first?.revoked).toBe(second?.revoked); expect(f.contacts()).toBe(1);
});

test('signature, issuer, subject, jti, audience, type, time and scope failures deny', async () => {
  const f = await fixture(); f.store.register(f.definition());
  for (const claims of [
    { iss: 'https://other.example' }, { sub: 'other-service' }, { jti: 'unregistered' }, { aud: 'urn:axbridge:connector' },
    { aud: ['urn:axbridge:agent', 'urn:axbridge:connector'] }, { exp: Math.floor(Date.now() / 1000) - 1 },
    { nbf: Math.floor(Date.now() / 1000) + 60 }, { iat: Math.floor(Date.now() / 1000) + 60 }, { scope: 'connector:connect' },
  ]) expect(await f.verify(await f.mint(claims))).toBeNull();
  expect(await f.verify(await f.mint({}, {}, true))).toBeNull();
  expect(await f.verify(await f.mint({}, { typ: 'JWT' }))).toBeNull();
  expect(await f.authority.verify({ use: 'connector', token: await f.mint() })).toBeNull();
  expect(await f.authority.verify({ use: 'browser', session: 'not-a-browser-session-provider' })).toBeNull();
  expect(await f.authority.verify({ use: 'agent', authorization: 'Basic invalid' })).toBeNull();
  expect(await f.verify('x'.repeat(16385))).toBeNull();
});

test('revocation commits before returning and aborts only its credential, persistently', async () => {
  const f = await fixture(); f.store.register(f.definition());
  f.store.register(f.definition({ credentialId: 'other-id', tokenId: 'other-jti' }));
  const lease = await f.verify(await f.mint()), other = await f.verify(await f.mint({ jti: 'other-jti' }));
  expect(lease).not.toBeNull(); expect(other).not.toBeNull();
  f.authority.revoke('host-assigned-a');
  expect(lease!.revoked.aborted).toBe(true); expect(other!.revoked.aborted).toBe(false);
  expect(f.store.get('host-assigned-a')?.revokedAt).not.toBeNull();
  expect(await f.verify(await f.mint())).toBeNull();
  f.authority.close(); f.store.close();
  const store = openCredentialStore(f.path), authority = createCredentialAuthority({ store, trust: f.trust, allowLoopbackHttp: true });
  cleanup.push(() => { authority.close(); store.close(); });
  expect(await authority.verify({ use: 'agent', authorization: `Bearer ${await f.mint()}` })).toBeNull();
});

test('revocation through another connection invalidates active leases; plain expiry denies new verification without signalling revocation', async () => {
  const f = await fixture(); f.store.register(f.definition());
  const lease = await f.verify(await f.mint()); expect(lease).not.toBeNull();
  const external = openCredentialStore(f.path); cleanup.push(() => external.close()); external.revoke('host-assigned-a');
  await abort(lease!.revoked); expect(await f.verify(await f.mint())).toBeNull();
  f.store.register(f.definition({ credentialId: 'short', tokenId: 'short', expiresAt: Date.now() + 800 }));
  const short = await f.verify(await f.mint({ jti: 'short' })); expect(short).not.toBeNull();
  await Bun.sleep(1300); expect(await f.verify(await f.mint({ jti: 'short' }))).toBeNull();
  // Consumers own expiry timing (grace for retiring bindings); only revocation aborts the lease signal.
  expect(short!.revoked.aborted).toBe(false);
  f.authority.revoke('short'); expect(short!.revoked.aborted).toBe(true);
});

test('revoke during a real pending JWKS request cannot install a late lease', async () => {
  const gate = Promise.withResolvers<void>(), f = await fixture({ gate: gate.promise }); f.store.register(f.definition());
  const pending = f.verify(await f.mint()); await f.requested.promise;
  f.authority.revoke('host-assigned-a'); gate.resolve(); expect(await pending).toBeNull();
});

test('close and catalog loss invalidate signals and close blocks late verifications', async () => {
  const f = await fixture(); f.store.register(f.definition()); const lease = await f.verify(await f.mint());
  f.store.close(); await abort(lease!.revoked); await expect(f.verify(await f.mint())).rejects.toThrow();
  const gate = Promise.withResolvers<void>(), late = await fixture({ gate: gate.promise }); late.store.register(late.definition());
  const pending = late.verify(await late.mint()); await late.requested.promise; late.authority.close(); gate.resolve();
  expect(await pending).toBeNull(); expect(await late.verify(await late.mint())).toBeNull();
});

test('live lease and pending verification bounds deny without evicting a valid lease', async () => {
  const f = await fixture({ maxLeases: 1 }); f.store.register(f.definition());
  f.store.register(f.definition({ credentialId: 'other', tokenId: 'other' }));
  const first = await f.verify(await f.mint()); expect(first).not.toBeNull();
  expect(await f.verify(await f.mint({ jti: 'other' }))).toBeNull(); expect(first!.revoked.aborted).toBe(false);
  f.authority.revoke('host-assigned-a'); expect(await f.verify(await f.mint({ jti: 'other' }))).not.toBeNull();
  const gate = Promise.withResolvers<void>(), blocked = await fixture({ maxPending: 1, gate: gate.promise }); blocked.store.register(blocked.definition());
  const pending = blocked.verify(await blocked.mint()); await blocked.requested.promise;
  expect(await blocked.verify(await blocked.mint())).toBeNull(); gate.resolve(); expect(await pending).not.toBeNull();
});

test('unsafe trust configuration, JWKS redirects and oversized JWKS fail closed', async () => {
  const f = await fixture();
  expect(() => createCredentialAuthority({ store: f.store, trust: f.trust })).toThrow();
  expect(() => createCredentialAuthority({ store: f.store, trust: [f.trust[0]!, { ...f.trust[1]!, audience: f.trust[0]!.audience }], allowLoopbackHttp: true })).toThrow();
  const redirect = await fixture({ jwks: 'redirect' }); redirect.store.register(redirect.definition());
  expect(await redirect.verify(await redirect.mint())).toBeNull(); expect(redirect.contacts()).toBe(1);
  const large = await fixture({ jwks: 'oversize' }); large.store.register(large.definition()); expect(await large.verify(await large.mint())).toBeNull();
});

test('distinct pinned bridge audiences share an issuer without widening token audience or purpose', async () => {
  const f = await fixture(), beta = 'https://bridge.example/b/beta/mcp';
  const authority = createCredentialAuthority({ store: f.store, trust: [...f.trust, { ...f.trust[0]!, audience: beta }], allowLoopbackHttp: true });
  cleanup.push(() => authority.close());
  const record = f.definition({ credentialId: 'beta-token', tokenId: 'beta-jti', audience: beta, capabilities: ['bridge:access'], bridgeIds: ['beta'] });
  f.store.register(record);
  const token = await f.mint({ aud: beta, jti: 'beta-jti', scope: 'bridge:access' });
  expect((await authority.verify({ use: 'agent', authorization: `Bearer ${token}` }))?.bridgeIds).toEqual(['beta']);
  expect(await authority.verify({ use: 'connector', token })).toBeNull();
  expect(await authority.verify({ use: 'agent', authorization: `Bearer ${await f.mint({ aud: [beta, 'urn:axbridge:agent'], jti: 'beta-jti' })}` })).toBeNull();
  expect(await authority.verify({ use: 'agent', authorization: `Bearer ${await f.mint({ aud: 'https://untrusted.example/mcp', jti: 'beta-jti' })}` })).toBeNull();
});

test('durable hosted revocation synchronously invalidates active access before acknowledgement', async () => {
  const f = await fixture(), record = f.definition({ capabilities: ['bridge:access'] });
  f.store.hosted.register('reviewed-public-client', record);
  const lease = await f.verify(await f.mint({ scope: 'bridge:access' })); expect(lease).not.toBeNull();
  f.store.hosted.revoke('reviewed-public-client'); f.authority.recheck();
  expect(lease!.revoked.aborted).toBe(true);
  expect(await f.verify(await f.mint({ scope: 'bridge:access' }))).toBeNull();
});

test('an owner-scoped agent credential (*) resolves to the owner\'s live bridges at verification, never a stale list', async () => {
  const f = await fixture();
  f.store.register(f.definition({ bridgeIds: ['*'] }));
  const owned: string[] = ['alpha'];
  const authority = createCredentialAuthority({ store: f.store, trust: f.trust, allowLoopbackHttp: true,
    ownerBridges: ownerId => ownerId === credentialPrincipalId(f.owner) ? [...owned] : [] });
  cleanup.push(() => authority.close());
  const first = await authority.verify({ use: 'agent', authorization: `Bearer ${await f.mint()}` });
  expect(first?.bridgeIds).toEqual(['alpha']);
  owned.push('beta');
  const second = await authority.verify({ use: 'agent', authorization: `Bearer ${await f.mint()}` });
  expect(second?.bridgeIds).toEqual(['alpha', 'beta']);
  // Without a resolver an owner-scoped credential grants nothing.
  expect((await f.verify(await f.mint()))?.bridgeIds).toEqual([]);
});
