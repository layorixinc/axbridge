import { memoryCatalog } from './helpers/bridge-catalog';
import { afterEach, expect, test } from 'bun:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createHostTokenPolicy } from '../src/app/host-identity';
import { openCredentialStore } from '../src/storage/credential-store';
import { createCredentialAuthority } from '../src/identity/authority';

const keys = await generateKeyPair('RS256');
const jwk = { ...await exportJWK(keys.publicKey), kid: 'owner-grant-fixture', alg: 'RS256', use: 'sig' };
const cleanup: Array<() => unknown | Promise<unknown>> = [];
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close(); });
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-owner-grant-')); cleanup.push(() => rm(root, { recursive: true, force: true }));
  const jwks = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => Response.json({ keys: [jwk] }) }); cleanup.push(() => jwks.stop(true));
  const issuer = `http://127.0.0.1:${jwks.port}`, audience = 'https://owner.example/resource';
  const catalog = openCredentialStore(join(root, 'credentials.sqlite')); cleanup.push(() => catalog.close());
  const authority = createCredentialAuthority({ store: catalog, allowLoopbackHttp: true, ownerBridges: () => ['alpha'], trust: [{ use: 'agent', issuer, audience,
    jwksUrl: issuer + '/jwks', algorithms: ['RS256'] }] }); cleanup.push(() => authority.close());
  const sessions = new Set(['a', 'b']); let calls = 0, ttl = 60, restricted = false;
  let gate: ReturnType<typeof Promise.withResolvers<void>> | undefined;
  let requested = Promise.withResolvers<void>();
  const mint = (seconds: number) => new SignJWT({ iss: issuer, sub: 'owner-service', client_id: 'owner-client', aud: audience,
    jti: crypto.randomUUID(), iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + seconds,
    scope: 'bridge:manage bridge:access' }).setProtectedHeader({ alg: 'RS256', typ: 'at+jwt', kid: jwk.kid }).sign(keys.privateKey);
  const session = (headers: Headers) => sessions.has(headers.get('cookie') ?? '');
  // Controlled session/issuance port for race tests; JWT verification and durable policy are real.
  const identity: Parameters<typeof createHostTokenPolicy>[0] = {
    issuer, ownerSubject: 'owner', hostedClients: [], hostedResources: [],
    isOwnerSession: async headers => session(headers), ownerAccessToken: () => mint(60),
    ownerSessionAccessToken: async headers => { if (!session(headers)) return null; calls++; requested.resolve(); await gate?.promise; return mint(ttl); },
    resetHostedClient: async () => { throw new Error('Unexpected hosted-client operation'); },
    disableHostedClient: async () => { throw new Error('Unexpected hosted-client operation'); },
    createMember: async () => { throw new Error('Unexpected member operation'); },
  };
  const get = catalog.get;
  catalog.get = id => { const record = get(id); return restricted && record ? { ...record, bridgeIds: ['beta'] } : record; };
  const policy = await createHostTokenPolicy(identity, authority, catalog, memoryCatalog('owner', ['alpha']));
  return { policy, catalog, authority, sessions, headers: new Headers({ cookie: 'a' }), other: new Headers({ cookie: 'b' }), calls: () => calls,
    ttl: (value: number) => { ttl = value; }, restrict: () => { restricted = true; },
    pause() { gate = Promise.withResolvers<void>(); requested = Promise.withResolvers<void>(); return { started: requested.promise, release: () => gate!.resolve() }; } };
}

test('internal grants single-flight and remain separate from explicit external grants and logged-out sessions', async () => {
  const f = await fixture();
  const grants = await Promise.all(Array.from({ length: 12 }, () => f.policy.management(f.headers)));
  expect(new Set(grants.map(grant => grant?.access_token)).size).toBe(1); expect(f.calls()).toBe(1);
  const internal = grants[0]!;
  const internalLease = await f.authority.verify({ use: 'agent', authorization: 'Bearer ' + internal.access_token });
  expect(internalLease?.bridgeIds).toEqual(['alpha']);
  const external = await f.policy.issue(f.headers);
  expect(external?.access_token).not.toBe(internal.access_token);
  const externalLease = await f.authority.verify({ use: 'agent', authorization: 'Bearer ' + external!.access_token });
  f.catalog.revoke(externalLease!.credentialId); f.authority.recheck();
  expect((await f.policy.management(f.headers))?.access_token).toBe(internal.access_token);
  f.sessions.delete('a'); expect(await f.policy.management(f.headers)).toBeNull();
  expect((await f.policy.management(f.other))?.access_token).toBe(internal.access_token); expect(f.calls()).toBe(2);
});

test('natural expiry rotates once and sticky revocation never silently mints around policy', async () => {
  const f = await fixture(); f.ttl(2);
  const first = (await f.policy.management(f.headers))!; f.ttl(60);
  await Bun.sleep(Math.max(0, first.expires_at * 1000 - Date.now() + 30));
  const renewed = await Promise.all(Array.from({ length: 6 }, () => f.policy.management(f.headers)));
  expect(new Set(renewed.map(grant => grant?.access_token)).size).toBe(1);
  expect(renewed[0]?.access_token).not.toBe(first.access_token); expect(f.calls()).toBe(2);
  const lease = await f.authority.verify({ use: 'agent', authorization: 'Bearer ' + renewed[0]!.access_token });
  f.catalog.revoke(lease!.credentialId);
  await expect(f.policy.management(f.headers)).rejects.toMatchObject({ status: 403, code: 'owner_grant_revoked' });
  expect(f.calls()).toBe(2);
});

test('current durable scope changes deny reuse instead of reissuing the old scope', async () => {
  const f = await fixture(); await f.policy.management(f.headers); f.restrict();
  await expect(f.policy.management(f.headers)).rejects.toMatchObject({ status: 403, code: 'owner_grant_policy_changed' });
  expect(f.calls()).toBe(1);
});

test('logout while issuance is pending does not return a grant to that caller', async () => {
  const f = await fixture(), gate = f.pause();
  const pending = f.policy.management(f.headers); await gate.started; f.sessions.delete('a'); gate.release();
  expect(await pending).toBeNull(); expect(f.calls()).toBe(1);
  const next = await f.policy.management(f.other); expect(next).not.toBeNull(); expect(f.calls()).toBe(2);
});

test('revocation during an expired-grant renewal cannot be bypassed by the pending issuance', async () => {
  const f = await fixture(); f.ttl(2);
  const first = (await f.policy.management(f.headers))!;
  const lease = await f.authority.verify({ use: 'agent', authorization: 'Bearer ' + first.access_token });
  await Bun.sleep(Math.max(0, first.expires_at * 1000 - Date.now() + 30)); f.ttl(60);
  const gate = f.pause(), pending = f.policy.management(f.headers); await gate.started;
  f.catalog.revoke(lease!.credentialId); gate.release();
  await expect(pending).rejects.toMatchObject({ status: 403, code: 'owner_grant_revoked' });
  await expect(f.policy.management(f.headers)).rejects.toMatchObject({ status: 403, code: 'owner_grant_revoked' });
  expect(f.calls()).toBe(2);
});
