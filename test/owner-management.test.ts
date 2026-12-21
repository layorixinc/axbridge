import { expect, test } from 'bun:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createVault } from '../src/secrets/vault';
import { openHostStore } from '../src/storage/host-store';
import { openCredentialStore } from '../src/storage/credential-store';
import { openBetterAuthIdentity } from '../src/identity/better-auth';
import { createCredentialAuthority } from '../src/identity/authority';
import { createHostTokenPolicy, startHostIdentityServer } from '../src/app/host-identity';
import { createOwnerManagement } from '../src/app/owner-management';
import { startHostListener } from '../src/app/listener';
import { createPublicationService } from '../src/bridge/service';
import { createEnrollmentService } from '../src/connector/enrollment-service';
import { createBindings } from '../src/tunnel/bindings';
import { freePort } from '../src/tunnel/native-http';

test('browser management enforces owner session, origin, durable CAS and secret-free enrollment history', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-owner-management-')), cleanup: Array<() => unknown | Promise<unknown>> = [];
  try {
    const port = await freePort(), origin = `http://127.0.0.1:${port}`, password = crypto.randomUUID(), email = 'owner@axbridge.invalid';
    const vault = await createVault({ directory: join(root, 'vault'), passphrase: crypto.randomUUID() }); cleanup.push(() => vault.close());
    const hosts = openHostStore(join(root, 'host.sqlite'), { forwardPorts: [17001, 17002, 17003, 17004, 17005, 17006], maxBridges: 8 }); cleanup.push(() => hosts.close());
    const catalog = openCredentialStore(join(root, 'credentials.sqlite')); cleanup.push(() => catalog.close());
    const identity = await openBetterAuthIdentity({ directory: join(root, 'identity'), issuer: origin + '/auth', secret: crypto.randomUUID(), owner: { email, password }, vault,
      ownerResource: 'https://owner.example/resource', connectorResource: 'https://connector.example/resource', initialize: true, allowLoopbackHttp: true, hostedResources: [], hostedClients: [] }); cleanup.push(() => identity.close());
    const authority = createCredentialAuthority({ store: catalog, allowLoopbackHttp: true, ownerBridges: ownerId => hosts.bridges.list(ownerId).map(b => b.id), trust: [
      { use: 'agent', issuer: identity.issuer, audience: 'https://owner.example/resource', jwksUrl: identity.issuer + '/jwks', algorithms: ['RS256'] },
      { use: 'connector', issuer: identity.issuer, audience: 'https://connector.example/resource', jwksUrl: identity.issuer + '/jwks', algorithms: ['RS256'] },
    ], jwksFetch: (url, init) => identity.handler(new Request(url, init)) }); cleanup.push(() => authority.close());
    const policy = await createHostTokenPolicy(identity, authority, catalog, hosts.bridges);
    const bindings = createBindings({ bridges: hosts.bridges, ports: [await freePort()], nextGeneration: () => 1, nativeOnline: async () => false, probe: async () => false,
      portClosed: async () => true, withdrawalTimeoutMs: 50 }); cleanup.push(() => bindings.invalidateAll());
    const publication = createPublicationService({ bridges: hosts.bridges, operations: hosts.publications, bindings, credentials: authority }); cleanup.push(() => publication.close());
    const enrollment = createEnrollmentService({ catalog, enrollments: catalog.enrollments, authority, bridges: hosts.bridges, vault, issuer: identity.connectors });
    const management = createOwnerManagement({ publicOrigin: origin, bridgeIds: () => hosts.bridges.list(policy.ownerPrincipal).map(b => b.id), hostedResource: origin + '/mcp', publication, enrollment, issue: policy.management });
    let ready = false;
    const server = startHostIdentityServer({ publicOrigin: origin, identity, policy, ready: () => ready, management: () => management }); cleanup.push(() => server.close());
    const listener = await startHostListener({ publicOrigin: origin, port, identity: server.url }); cleanup.push(() => listener.close());
    const login = await fetch(origin + '/auth/sign-in/email', { method: 'POST', headers: { origin, 'content-type': 'application/json' }, body: JSON.stringify({ email, password }) });
    expect(login.ok).toBe(true); await login.body?.cancel();
    const cookie = login.headers.getSetCookie().map(value => value.split(';')[0]).join('; ');
    const post = (path: string, body: unknown, headers: Record<string, string> = { cookie, origin }) => fetch(origin + path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
    expect((await fetch(origin + '/owner/bridges', { headers: { cookie } })).status).toBe(503);
    ready = true;
    expect((await fetch(origin + '/owner', { redirect: 'manual' })).status).toBe(303);
    expect((await fetch(origin + '/owner/bridges')).status).toBe(401);
    const command = { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha' };
    const forbidden: Record<string, string>[] = [{ origin }, { cookie }, { cookie, origin: 'https://attacker.invalid' }, { cookie, origin, 'sec-fetch-site': 'cross-site' }];
    for (const headers of forbidden) {
      expect([401, 403]).toContain((await post('/owner/bridges', command, headers)).status);
      expect(hosts.bridges.get('alpha')).toBeNull();
    }
    const created = await post('/owner/bridges', command); expect(created.status).toBe(201);
    const createdReceipt = await created.json() as { phase: string; operationId: string };
    expect(createdReceipt.phase).toBe('applied');
    const reconciled = await fetch(origin + '/owner/requests/' + command.requestId, { headers: { cookie } });
    expect(reconciled.status).toBe(200);
    expect(await reconciled.json()).toMatchObject({ operationId: createdReceipt.operationId, phase: 'applied' });
    expect(hosts.bridges.get('alpha')?.revision).toBe(1);
    for (let read = 0; read < 40; read++) {
      const response = await fetch(origin + '/owner/operations/' + createdReceipt.operationId, { headers: { cookie } });
      expect(response.status).toBe(200); await response.body?.cancel();
    }
    // Dynamic bridges: the owner may create any valid unused name; reserved names are refused, deleted names are retired for good.
    expect((await post('/owner/bridges', { ...command, requestId: crypto.randomUUID(), bridgeId: 'beta' })).status).toBe(201);
    expect((await post('/owner/bridges', { ...command, requestId: crypto.randomUUID(), bridgeId: 'auth' })).status).toBe(400);
    expect((await post('/owner/bridges/beta/delete', { bridgeId: 'beta' })).status).toBe(400); // explicit confirmation required
    const deleted = await post('/owner/bridges/beta/delete', { bridgeId: 'beta', confirm: true }); expect(deleted.status).toBe(200);
    expect(hosts.bridges.get('beta')).toBeNull(); expect(hosts.bridges.isTombstoned('beta')).toBe(true);
    expect((await post('/owner/bridges', { ...command, requestId: crypto.randomUUID(), bridgeId: 'beta' })).status).toBe(409);
    expect((await post('/owner/bridges/alpha/publication', { ...command, requestId: crypto.randomUUID(), bridgeId: 'beta', expectedRevision: 1, desiredState: 'published' })).status).toBe(400);
    const publish = { ...command, requestId: crypto.randomUUID(), expectedRevision: 1, desiredState: 'published' };
    expect((await post('/owner/bridges/alpha/publication', publish)).ok).toBe(true);
    expect((await post('/owner/bridges/alpha/publication', { ...publish, requestId: crypto.randomUUID() })).status).toBe(409);
    expect(hosts.bridges.get('alpha')?.revision).toBe(2);
    const issued = await post('/owner/enrollments', { ...command, requestId: crypto.randomUUID(), ttlSeconds: 120 }); expect(issued.status).toBe(201);
    const invitation = await issued.json() as { operationId: string; enrollmentToken: string };
    expect(invitation.enrollmentToken).toMatch(/^axenr1_/);
    const snapshot = await fetch(origin + '/owner/bridges', { headers: { cookie } });
    const text = await snapshot.text(), parsed = JSON.parse(text);
    expect(parsed.bridges[0].view.connection).toBe('waiting');
    expect(parsed.bridges[0].enrollments[0]).toMatchObject({ operationId: invitation.operationId, state: 'issued' });
    expect(parsed.bridges[0].enrollments[0].grantExpiresAt).toBeGreaterThan(Date.now());
    for (const secret of [invitation.enrollmentToken, 'clientSecret', 'tokenHash', 'bundleRef', 'access_token']) expect(text).not.toContain(secret);
    const status = await fetch(origin + '/owner/enrollments/' + invitation.operationId, { headers: { cookie } }); expect(status.status).toBe(200);
    // Extend: only a registered enrollment, exact body, then the grant end moves forward.
    const notYet = await post('/owner/enrollments/' + invitation.operationId + '/extend', { version: 1 });
    expect(notYet.status).toBe(409); expect(await notYet.json()).toMatchObject({ code: 'enrollment_not_registered' });
    await enrollment.redeem(invitation.enrollmentToken);
    catalog.enrollments.extend(invitation.operationId, Date.now() - 1);
    expect((await post('/owner/enrollments/' + invitation.operationId + '/extend', { version: 1, days: 9999 })).status).toBe(400);
    const extended = await post('/owner/enrollments/' + invitation.operationId + '/extend', { version: 1 });
    expect(extended.status).toBe(200);
    expect((await extended.json() as { grantExpiresAt: number }).grantExpiresAt).toBeGreaterThan(Date.now() + 80 * 86_400_000);
    expect((await post('/owner/enrollments/' + invitation.operationId + '/revoke', { version: 1 })).status).toBe(200);
    expect((await post('/owner/enrollments/' + invitation.operationId + '/extend', { version: 1 })).status).toBe(409);
    expect(catalog.enrollments.get(invitation.operationId)?.state).toBe('revoked');
    expect(catalog.enrollments.get(invitation.operationId)?.issuerCleanup).toBe('deleted');
    await expect(enrollment.redeem(invitation.enrollmentToken)).rejects.toMatchObject({ status: 409 });
    expect((await fetch(origin + '/owner/bridges?token=private', { headers: { cookie } })).status).toBe(400);
    expect((await fetch(origin + '/owner/bridges', { headers: { cookie, origin: 'https://attacker.invalid' } })).status).toBe(403);
    let limited: Response | undefined;
    for (let attempt = 0; attempt < 25; attempt++) {
      const response = await post('/owner/access-token', {});
      if (response.status === 429) { limited = response; break; }
      expect(response.status).toBe(200); await response.body?.cancel();
    }
    expect(limited?.status).toBe(429);
    expect(Number(limited!.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(await limited!.json()).toEqual({ code: 'identity_token_rate_limited' });
    const stillReadable = await fetch(origin + '/owner/operations/' + createdReceipt.operationId, { headers: { cookie } });
    expect(stillReadable.status).toBe(200); await stillReadable.body?.cancel();
    const logout = await post('/auth/sign-out', {}); expect(logout.ok).toBe(true);
    expect((await post('/owner/enrollments', { ...command, requestId: crypto.randomUUID(), ttlSeconds: 120 })).status).toBe(401);
    expect((await fetch(origin + '/owner/bridges', { headers: { cookie } })).status).toBe(401);
  } finally { for (const close of cleanup.reverse()) await close(); await rm(root, { recursive: true, force: true }); }
}, 60000);
