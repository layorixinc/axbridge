import { parseConnectorCredential } from '../src/wire/contracts';
import { afterEach, expect, test } from 'bun:test';
import { Database } from 'bun:sqlite';
import { mkdtemp, rm, readFile, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { openCredentialStore } from '../src/storage/credential-store';
import { createCredentialAuthority } from '../src/identity/authority';
import { credentialPrincipalId } from '../src/identity/records';
import { createEnrollmentService } from '../src/connector/enrollment-service';
import { createEnrollmentServer } from '../src/connector/enrollment-server';
import { enrollConnector } from '../src/connector/client';
import type { SecretStore } from '../src/secrets/store';
import type { ConnectorIssuer } from '../src/connector/issuer';

const keys = await generateKeyPair('RS256');
const jwk = { ...await exportJWK(keys.publicKey), alg: 'RS256', kid: 'enrollment-test' };
const cleanup: Array<() => void | Promise<void>> = [];
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close(); });
async function fixture(options: { gate?: Promise<void>; fail?: boolean } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-enrollment-test-')); cleanup.push(() => rm(root, { recursive: true, force: true }));
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => Response.json({ keys: [jwk] }) }); cleanup.push(async () => { await server.stop(true); });
  const issuer = `http://127.0.0.1:${server.port}`, resource = 'https://connector.axbridge.invalid';
  const path = join(root, 'catalog.sqlite'), catalog = openCredentialStore(path); cleanup.push(() => catalog.close());
  const authority = createCredentialAuthority({ store: catalog, allowLoopbackHttp: true, sweepIntervalMs: 20, trust: [
    { use: 'agent', issuer, audience: 'https://management.axbridge.invalid', jwksUrl: issuer + '/jwks', algorithms: ['RS256'] },
    { use: 'connector', issuer, audience: resource, jwksUrl: issuer + '/jwks', algorithms: ['RS256'] },
  ] }); cleanup.push(() => authority.close());
  const owner = { issuer: 'https://owner.example', subject: 'owner-a' };
  const mint = (id: string, clientId: string, management = false) => new SignJWT({ client_id: clientId, scope: management ? 'bridge:manage' : 'connector:connect' })
    .setProtectedHeader({ alg: 'RS256', kid: jwk.kid, typ: 'at+jwt' }).setIssuer(issuer).setSubject(clientId).setJti(id)
    .setAudience(management ? 'https://management.axbridge.invalid' : resource).setIssuedAt().setExpirationTime('2m').sign(keys.privateKey);
  catalog.register({ credentialId: 'owner-credential', issuer, subject: 'owner-client', tokenId: 'owner-token', owner,
    use: 'agent', audience: 'https://management.axbridge.invalid', capabilities: ['bridge:manage'], bridgeIds: ['alpha', 'beta'], expiresAt: Date.now() + 120000 });
  const authorization = `Bearer ${await mint('owner-token', 'owner-client', true)}`;
  const secrets = new Map<string, string>();
  const vault: SecretStore = { async get(ref) { return secrets.get(ref) ?? null; }, async set(ref, value) { secrets.set(ref, value); }, async delete(ref) { secrets.delete(ref); } };
  let issued = 0, removed = 0;
  const provisioned = Promise.withResolvers<void>();
  const provider: ConnectorIssuer = { issuer, resource,
    async provision(operationId, onRegistered) {
      issued++; provisioned.resolve(); await options.gate;
      if (options.fail) throw new Error('Synthetic uncertain issuer failure');
      const clientId = `client-${operationId}`, managementRef = `management:${operationId}`;
      await vault.set(managementRef, 'synthetic-management-secret');
      const client = { issuer, clientId, managementUri: `${issuer}/reg/${clientId}`, managementRef };
      onRegistered(client);
      return { ...client, resource, clientSecret: 'synthetic-client-secret', accessToken: await mint(crypto.randomUUID(), clientId) };
    },
    async remove() { removed++; },
  };
  let revision = 1;
  const bridges = { get: (id: string) => ['alpha', 'beta'].includes(id) ? { id, ownerId: credentialPrincipalId(id === 'alpha' ? owner : { ...owner, subject: 'other' }),
    connectorId: `connector-${id}`, revision, desiredState: 'unpublished' as const } : null };
  const service = createEnrollmentService({ catalog, enrollments: catalog.enrollments, authority, bridges, vault, issuer: provider });
  const invite = (bridgeId = 'alpha', ttlSeconds = 60) => service.invite(authorization, { requestId: crypto.randomUUID(), bridgeId, ttlSeconds });
  return { root, path, catalog, authority, issuer, resource, service, provider, authorization, invite, mint, owner, vault, secrets,
    provisioned, issued: () => issued, removed: () => removed, changeRevision: () => { revision++; } };
}

test('owner authorization denies before provisioning and caller identity/destination fields reject', async () => {
  const f = await fixture();
  await expect(f.service.invite('Bearer invalid', { requestId: crypto.randomUUID(), bridgeId: 'alpha', ttlSeconds: 60 })).rejects.toMatchObject({ status: 401 });
  await expect(f.invite('beta')).rejects.toMatchObject({ status: 403 });
  expect(f.issued()).toBe(0);
  const http = createEnrollmentServer({ service: f.service, hostname: '127.0.0.1', port: 0, publicOrigin: 'https://enrollment.test' }); cleanup.push(() => http.close());
  const response = await fetch(`${http.url}/enrollments`, { method: 'POST', headers: { host: 'enrollment.test', authorization: f.authorization, 'content-type': 'application/json' },
    body: JSON.stringify({ version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', ttlSeconds: 60, ownerId: 'attacker', localEndpoint: 'http://private/' }) });
  expect(response.status).toBe(400); expect(f.issued()).toBe(0);
});

test('concurrent redemption has one durable winner and no raw invitation or credential in metadata', async () => {
  const f = await fixture(), issued = await f.invite();
  const results = await Promise.allSettled([f.service.redeem(issued.enrollmentToken), f.service.redeem(issued.enrollmentToken)]);
  expect(results.filter(result => result.status === 'fulfilled')).toHaveLength(1);
  const winner = results.find(result => result.status === 'fulfilled'); expect(winner?.status).toBe('fulfilled');
  if (winner?.status !== 'fulfilled') throw new Error('No redeemed credential');
  expect(winner.value.connection).toBe('registered'); expect(winner.value.connectorId).toBe('connector-alpha');
  const bundle = parseConnectorCredential(winner.value.credential);
  expect(await f.authority.verify({ use: 'connector', token: bundle.accessToken })).not.toBeNull();
  await expect(f.service.redeem(issued.enrollmentToken)).rejects.toMatchObject({ status: 409 });
  const second = openCredentialStore(f.path); cleanup.push(() => second.close());
  expect(second.enrollments.get(issued.operationId)?.state).toBe('registered');
  f.authority.close(); f.catalog.close(); second.close();
  for (const name of await readdir(f.root)) {
    const bytes = await readFile(join(f.root, name));
    expect(bytes.includes(Buffer.from(issued.enrollmentToken))).toBe(false);
    expect(bytes.includes(Buffer.from(bundle.clientSecret))).toBe(false);
    expect(bytes.includes(Buffer.from(bundle.accessToken))).toBe(false);
  }
});

test('spent capability remains spent after catalog/service restart', async () => {
  const f = await fixture(), invitation = await f.invite(); await f.service.redeem(invitation.enrollmentToken);
  f.authority.close(); f.catalog.close();
  const reopened = openCredentialStore(f.path); cleanup.push(() => reopened.close());
  expect(reopened.enrollments.get(invitation.operationId)?.state).toBe('registered');
  expect(() => reopened.enrollments.redeem(invitation.enrollmentToken, Date.now())).toThrow();
});

test('expired, revision-stale and creator-revoked invitations cannot register credentials', async () => {
  const f = await fixture(), invitation = await f.invite();
  f.changeRevision(); await expect(f.service.redeem(invitation.enrollmentToken)).rejects.toMatchObject({ status: 409 });
  const revoked = await fixture(), revokeInvite = await revoked.invite(); revoked.authority.revoke('owner-credential');
  await expect(revoked.service.redeem(revokeInvite.enrollmentToken)).rejects.toMatchObject({ status: 403 });
  const expired = await fixture(), short = await expired.invite('alpha', 1);
  await new Promise(resolve => setTimeout(resolve, Math.max(0, short.expiresAt - Date.now() + 5)));
  await expect(expired.service.redeem(short.enrollmentToken)).rejects.toMatchObject({ status: 410 });
});

test('uncertain issuance is durable, never replayed and never reports an issued credential', async () => {
  const f = await fixture({ fail: true }), requestId = crypto.randomUUID();
  await expect(f.service.invite(f.authorization, { requestId, bridgeId: 'alpha', ttlSeconds: 60 })).rejects.toMatchObject({ status: 503, operationId: requestId });
  expect(f.catalog.enrollments.get(requestId)?.state).toBe('indeterminate');
  await expect(f.service.invite(f.authorization, { requestId, bridgeId: 'alpha', ttlSeconds: 60 })).rejects.toMatchObject({ status: 409 });
  expect(f.issued()).toBe(1); expect(f.catalog.enrollments.get(requestId)?.definition).toBeNull();
});

test('owner revocation during issuance cannot activate a late result', async () => {
  const gate = Promise.withResolvers<void>(), f = await fixture({ gate: gate.promise });
  const pending = f.invite(); await f.provisioned.promise; f.authority.revoke('owner-credential'); gate.resolve();
  await expect(pending).rejects.toMatchObject({ status: 403 }); expect(f.removed()).toBe(1);
});

test('renewal retires predecessors for the drain grace instead of revoking them; owner revocation clears every live credential', async () => {
  const f = await fixture(), invitation = await f.invite(), result = await f.service.redeem(invitation.enrollmentToken);
  const bundle = parseConnectorCredential(result.credential), initial = await f.authority.verify({ use: 'connector', token: bundle.accessToken });
  const fresh = await f.mint(crypto.randomUUID(), bundle.clientId), renewed = await f.service.renew(`Bearer ${fresh}`);
  expect(renewed.credentialId).not.toBe(bundle.credentialId);
  // Overlapped renewal: the predecessor binding must keep serving while the successor connects and drains.
  expect(initial?.revoked.aborted).toBe(false);
  expect(await f.authority.verify({ use: 'connector', token: bundle.accessToken })).not.toBeNull();
  expect(await f.authority.verify({ use: 'connector', token: fresh })).not.toBeNull();
  expect((await f.service.renew(`Bearer ${fresh}`)).credentialId).toBe(renewed.credentialId);
  const second = await f.mint(crypto.randomUUID(), bundle.clientId); await f.service.renew(`Bearer ${second}`);
  // A second rotation inside the grace window must not cut a predecessor that may still be draining.
  expect(initial?.revoked.aborted).toBe(false);
  expect(await f.authority.verify({ use: 'connector', token: fresh })).not.toBeNull();
  f.authority.revoke((await f.service.renew(`Bearer ${second}`)).credentialId);
  await expect(f.service.renew(`Bearer ${await f.mint(crypto.randomUUID(), bundle.clientId)}`)).rejects.toMatchObject({ status: 403 });
  await f.service.revoke(f.authorization, invitation.operationId);
  expect(initial?.revoked.aborted).toBe(true);
  expect(await f.authority.verify({ use: 'connector', token: bundle.accessToken })).toBeNull();
  expect(await f.authority.verify({ use: 'connector', token: fresh })).toBeNull();
  expect(await f.authority.verify({ use: 'connector', token: second })).toBeNull();
  await expect(f.service.renew(`Bearer ${await f.mint(crypto.randomUUID(), bundle.clientId)}`)).rejects.toMatchObject({ status: 403 });
});

test('missing local consent makes no request; local persistence failure reports remote abandonment', async () => {
  const f = await fixture(), http = createEnrollmentServer({ service: f.service, hostname: '127.0.0.1', port: 0, publicOrigin: 'http://127.0.0.1', allowLoopbackHttp: true }); cleanup.push(() => http.close());
  const invitation = await f.invite();
  const store = { credentialRef: 'local-bundle', async read() { return null; }, async readCredential() { return null; },
    async saveEnrollment() { throw new Error('Synthetic disk failure'); }, async replaceCredential() { throw new Error('Not used'); }, async close() {} };
  await expect(enrollConnector({ hostOrigin: http.url, enrollmentToken: invitation.enrollmentToken, approvedEndpoint: 'http://192.168.1.1/mcp', store,
    signal: new AbortController().signal, allowLoopbackHttp: true })).rejects.toThrow();
  expect(f.catalog.enrollments.get(invitation.operationId)?.state).toBe('issued');
  await expect(enrollConnector({ hostOrigin: http.url, enrollmentToken: invitation.enrollmentToken, approvedEndpoint: 'http://127.0.0.1:5555/mcp', store,
    signal: new AbortController().signal, allowLoopbackHttp: true })).rejects.toMatchObject({ remoteCleanup: 'revoked' });
  expect(f.catalog.enrollments.get(invitation.operationId)?.state).toBe('revoked');
});

test('version-1 credential migration preserves grants and sticky revocation', async () => {
  const f = await fixture();
  f.authority.revoke('owner-credential'); const previous = f.catalog.get('owner-credential');
  f.authority.close(); f.catalog.close();
  const legacy = new Database(f.path);
  legacy.run('DROP TABLE api_keys'); legacy.run('DROP TABLE bridge_members'); legacy.run('DROP TABLE hosted_credentials'); legacy.run('DROP TABLE hosted_clients');
  legacy.run('DROP TABLE enrollments'); legacy.run('PRAGMA user_version=1'); legacy.close();
  const upgraded = openCredentialStore(f.path); cleanup.push(() => upgraded.close());
  expect(upgraded.get('owner-credential')).toEqual(previous);
  expect(upgraded.get('owner-credential')?.revokedAt).not.toBeNull();
  expect(upgraded.lookup(f.issuer, 'owner-client', 'owner-token')?.bridgeIds).toEqual(['alpha', 'beta']);
});

test('bearer management refuses browser Origin and cookies before issuer side effects', async () => {
  const f = await fixture(), http = createEnrollmentServer({ service: f.service, hostname: '127.0.0.1', port: 0, publicOrigin: 'https://enrollment.test' });
  cleanup.push(() => http.close());
  const deniedHeaders: Array<Record<string, string>> = [{ origin: 'https://other.example' }, { cookie: 'session=not-authentication' }];
  for (const extra of deniedHeaders) {
    const response = await fetch(http.url + '/enrollments', { method: 'POST',
      headers: { host: 'enrollment.test', authorization: f.authorization, 'content-type': 'application/json', ...extra },
      body: JSON.stringify({ version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', ttlSeconds: 60 }) });
    expect(response.status).toBe(403); await response.body?.cancel();
  }
  expect(f.issued()).toBe(0);
});

test('revoking an in-flight operation prevents late activation and cleans the known issuer client', async () => {
  const gate = Promise.withResolvers<void>(), f = await fixture({ gate: gate.promise }), requestId = crypto.randomUUID();
  const pending = f.service.invite(f.authorization, { requestId, bridgeId: 'alpha', ttlSeconds: 60 });
  await f.provisioned.promise;
  try { await f.service.revoke(f.authorization, requestId); } finally { gate.resolve(); }
  await expect(pending).rejects.toMatchObject({ status: 409 });
  const operation = f.catalog.enrollments.get(requestId);
  expect(operation?.state).toBe('revoked');
  expect(f.catalog.get(operation!.credentialId)).toBeNull();
  expect(f.removed()).toBe(1);
});

test('credential decode failures do not expose decrypted material in errors', () => {
  const marker = `synthetic-private-${crypto.randomUUID()}`;
  for (const text of [marker, JSON.stringify(marker)]) {
    let failure: unknown;
    try { parseConnectorCredential(text); } catch (error) { failure = error; }
    expect(failure).toBeInstanceOf(Error); if (failure instanceof Error) expect(failure.message).not.toContain(marker);
  }
});
