import { memoryCatalog } from './helpers/bridge-catalog';
import { expect, test } from 'bun:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { createVault } from '../src/secrets/vault';
import { openCredentialStore } from '../src/storage/credential-store';
import { createCredentialAuthority } from '../src/identity/authority';
import { LaunchConfigSchema } from '../src/config/launch';
import { openHostIdentity, createHostTokenPolicy, startHostIdentityServer } from '../src/app/host-identity';
import { startHostListener } from '../src/app/listener';
import { freePort } from '../src/tunnel/native-http';

test('real owner login creates only reviewed bridge grants and logout stops new issuance', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-host-identity-'));
  const cleanup: Array<() => unknown | Promise<unknown>> = [];
  try {
    const vault = await createVault({ directory: join(root, 'vault'), passphrase: crypto.randomUUID() }); cleanup.push(() => vault.close());
    const port = await freePort(), publicOrigin = `http://127.0.0.1:${port}`;
    const config = LaunchConfigSchema.parse({ role: 'host', stateDirectory: root, asset: { path: resolve('frps.exe'), sha256: 'a'.repeat(64), noticesPath: resolve('NOTICE') },
      development: true, publicOrigin, listenPort: port, controlPort: await freePort(), forwardPorts: [await freePort(), await freePort(), await freePort()],
      limits: { maxConcurrent: 4, maxBodyBytes: 65536, maxDurationMs: 30000 }, ownerBridgeIds: ['alpha'], maxBridges: 32, identity: { ownerEmail: 'owner@axbridge.invalid' } });
    if (config.role !== 'host') throw new Error('Wrong fixture role');
    const password = crypto.randomUUID();
    const host = await openHostIdentity(config, root, vault, true, password); cleanup.push(() => host.identity.close());
    const catalog = openCredentialStore(join(root, 'credentials.sqlite'), { keyIssuer: publicOrigin + '/keys' }); cleanup.push(() => catalog.close());
    const authority = createCredentialAuthority({ store: catalog, trust: host.trust, jwksFetch: host.jwksFetch, allowLoopbackHttp: true, ownerBridges: () => ['alpha'], keyIssuer: publicOrigin + '/keys' }); cleanup.push(() => authority.close());
    // The public port is not listening: bootstrap proof must use only the pinned local identity component.
    const policy = await createHostTokenPolicy(host.identity, authority, catalog, memoryCatalog('owner', config.ownerBridgeIds));
    let ready = false;
    const server = startHostIdentityServer({ publicOrigin, identity: host.identity, policy, ready: () => ready }); cleanup.push(() => server.close());
    const listener = await startHostListener({ publicOrigin, port, identity: server.url }); cleanup.push(() => listener.close());
    const login = (value: string) => fetch(publicOrigin + '/auth/sign-in/email', { method: 'POST', headers: { origin: publicOrigin, 'content-type': 'application/json' },
      body: JSON.stringify({ email: config.identity.ownerEmail, password: value }) });
    const wrong = await login('incorrect-owner-password'); expect(wrong.status).toBe(401); await wrong.body?.cancel();
    const authenticated = await login(password); expect(authenticated.ok).toBe(true); await authenticated.body?.cancel();
    const cookie = authenticated.headers.getSetCookie().map(value => value.split(';')[0]).join('; ');
    const tokenRequest = (headers: Record<string, string>, body = '{}') => fetch(publicOrigin + '/owner/access-token', {
      method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body });
    let response = await tokenRequest({ cookie, origin: publicOrigin }); expect(response.status).toBe(503); await response.body?.cancel();
    ready = true;
    const forbidden: Record<string, string>[] = [{ origin: publicOrigin }, { cookie }, { cookie, origin: 'https://attacker.invalid' }];
    for (const headers of forbidden) {
      response = await tokenRequest(headers); expect([401, 403]).toContain(response.status); await response.body?.cancel();
    }
    response = await tokenRequest({ cookie, origin: publicOrigin }, '{"bridgeIds":["beta"]}'); expect(response.status).toBe(400); await response.body?.cancel();
    response = await tokenRequest({ cookie, origin: publicOrigin }); expect(response.ok).toBe(true);
    const grant = await response.json() as { access_token: string };
    const lease = await authority.verify({ use: 'agent', authorization: `Bearer ${grant.access_token}` });
    expect(lease?.bridgeIds).toEqual(['alpha']); expect(lease?.capabilities).toEqual(['bridge:manage', 'bridge:access']);
    // API keys: owner-session + same-origin only; the secret is returned once, verifies as an agent credential, is listed without secrets, and revocation ends live leases.
    const keyRequest = (headers: Record<string, string>, body: string) => fetch(publicOrigin + '/owner/api-keys', { method: 'POST', headers: { ...headers, 'content-type': 'application/json' }, body });
    for (const headers of forbidden) { const denied = await keyRequest(headers, '{"name":"x","bridgeIds":["*"]}'); expect([401, 403]).toContain(denied.status); await denied.body?.cancel(); }
    response = await keyRequest({ cookie, origin: publicOrigin }, '{"name":"x","bridgeIds":["nope-bridge"]}'); expect(response.status).toBe(403); await response.body?.cancel();
    response = await keyRequest({ cookie, origin: publicOrigin }, '{"name":"inspector","bridgeIds":["*"],"ttlDays":30}'); expect(response.status).toBe(200);
    const issuedKey = await response.json() as { keyId: string; secret: string; expiresAt: number };
    expect(issuedKey.secret).toMatch(/^axk_/); expect(issuedKey.expiresAt - Date.now()).toBeGreaterThan(29 * 86_400_000);
    response = await keyRequest({ cookie, origin: publicOrigin }, '{"name":"bad","bridgeIds":["*"],"ttlDays":-1}'); expect(response.status).toBe(400); await response.body?.cancel();
    response = await keyRequest({ cookie, origin: publicOrigin }, '{"name":"forever","bridgeIds":["*"],"ttlDays":0}'); expect(response.status).toBe(200);
    const foreverKey = await response.json() as { secret: string; expiresAt: number | null }; expect(foreverKey.expiresAt).toBeNull();
    expect(await authority.verify({ use: 'agent', authorization: `Bearer ${foreverKey.secret}` })).not.toBeNull();
    const keyLease = await authority.verify({ use: 'agent', authorization: `Bearer ${issuedKey.secret}` });
    expect(keyLease?.bridgeIds).toEqual(['alpha']); expect(keyLease?.capabilities).toEqual(['bridge:access']); expect(keyLease?.principal.id).toBe(policy.ownerPrincipal);
    const listing = await fetch(publicOrigin + '/owner/api-keys', { headers: { cookie } }); expect(listing.status).toBe(200);
    const listed = await listing.text(); expect(listed).toContain('"inspector"'); expect(listed).not.toContain(issuedKey.secret.split('.')[1]!);
    const accessPageHtml = await (await fetch(publicOrigin + '/auth/access', { headers: { cookie } })).text(); expect(accessPageHtml).toContain('API keys'); expect(accessPageHtml).not.toContain(issuedKey.secret.split('.')[1]!);
    response = await fetch(publicOrigin + '/owner/api-keys/revoke', { method: 'POST', headers: { cookie, origin: publicOrigin, 'content-type': 'application/json' }, body: JSON.stringify({ keyId: issuedKey.keyId }) });
    expect(response.status).toBe(200); await response.body?.cancel();
    expect(keyLease?.revoked.aborted).toBe(true);
    expect(await authority.verify({ use: 'agent', authorization: `Bearer ${issuedKey.secret}` })).toBeNull();
    // Bridges are catalog records now: a different seed list does not invalidate the bootstrap, a different owner email still does.
    const reopened = await openHostIdentity({ ...config, ownerBridgeIds: ['beta'] }, root, vault, false); await reopened.identity.close();
    await expect(openHostIdentity({ ...config, identity: { ...config.identity, ownerEmail: 'other@axbridge.invalid' } }, root, vault, false)).rejects.toThrow();
    const logout = await fetch(publicOrigin + '/auth/sign-out', { method: 'POST', headers: { cookie, origin: publicOrigin, 'content-type': 'application/json' }, body: '{}' });
    expect(logout.ok).toBe(true); await logout.body?.cancel();
    response = await tokenRequest({ cookie, origin: publicOrigin }); expect(response.status).toBe(401); await response.body?.cancel();
  } finally { for (const close of cleanup.reverse()) await close(); await rm(root, { recursive: true, force: true }); }
}, 45000);

test('the app entry route sends anonymous browsers to login with a bounded return path, refuses foreign hosts, and hands an admitted session a one-time grant on the app host', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-host-app-entry-'));
  const cleanup: Array<() => unknown | Promise<unknown>> = [];
  try {
    const vault = await createVault({ directory: join(root, 'vault'), passphrase: crypto.randomUUID() }); cleanup.push(() => vault.close());
    const port = await freePort(), publicOrigin = `http://127.0.0.1:${port}`;
    const config = LaunchConfigSchema.parse({ role: 'host', stateDirectory: root, development: true, publicOrigin, listenPort: port, controlPort: await freePort(), forwardPorts: [await freePort(), await freePort(), await freePort()],
      limits: { maxConcurrent: 4, maxBodyBytes: 65536, maxDurationMs: 30000 }, ownerBridgeIds: ['alpha'], identity: { ownerEmail: 'owner@axbridge.invalid' }, appHostSuffix: 'agxbridge.test' });
    if (config.role !== 'host') throw new Error('Wrong fixture role');
    const password = crypto.randomUUID();
    const host = await openHostIdentity(config, root, vault, true, password); cleanup.push(() => host.identity.close());
    const catalog = openCredentialStore(join(root, 'credentials.sqlite'), { keyIssuer: publicOrigin + '/keys' }); cleanup.push(() => catalog.close());
    const authority = createCredentialAuthority({ store: catalog, trust: host.trust, jwksFetch: host.jwksFetch, allowLoopbackHttp: true, ownerBridges: () => ['alpha'], keyIssuer: publicOrigin + '/keys' }); cleanup.push(() => authority.close());
    const policy = await createHostTokenPolicy(host.identity, authority, catalog, memoryCatalog('owner', config.ownerBridgeIds));
    const grants: Array<{ appHost: string; subject: string | null }> = [];
    const server = startHostIdentityServer({ publicOrigin, identity: host.identity, policy, ready: () => true,
      appAccess: { suffix: 'agxbridge.test', async grant(headers, appHost) { const subject = await host.identity.sessionSubject(headers); grants.push({ appHost, subject }); return !subject ? 'anonymous' : appHost.startsWith('alpha.') ? { grant: 'g-' + grants.length } : 'forbidden'; } } });
    cleanup.push(() => server.close());
    const listener = await startHostListener({ publicOrigin, port, identity: server.url, appHostSuffix: 'agxbridge.test' }); cleanup.push(() => listener.close());
    const entry = (query: string, headers: Record<string, string> = {}) => fetch(publicOrigin + '/auth/app' + query, { headers, redirect: 'manual' });
    let response = await entry('?host=alpha.agxbridge.test&next=%2F%23abc');
    expect(response.status).toBe(303); expect(response.headers.get('location')).toBe(publicOrigin + '/auth/login?return_to=' + encodeURIComponent('/auth/app?host=alpha.agxbridge.test&next=%2F%23abc')); await response.body?.cancel();
    for (const bad of ['?host=www.agxbridge.test&next=%2F', '?host=alpha.other.test&next=%2F', '?host=alpha.agxbridge.test&next=https%3A%2F%2Fevil.test', '?host=alpha.agxbridge.test&next=%2F&extra=1']) {
      response = await entry(bad); expect(response.status).toBe(400); await response.body?.cancel();
    }
    const login = await fetch(publicOrigin + '/auth/login?return_to=' + encodeURIComponent('/auth/app?host=alpha.agxbridge.test&next=%2F'));
    expect(login.status).toBe(200); expect(await login.text()).toContain('name="return_to"');
    const rejectedReturn = await fetch(publicOrigin + '/auth/login?return_to=' + encodeURIComponent('https://evil.test/')); expect(rejectedReturn.status).toBe(400); await rejectedReturn.body?.cancel();
    const authenticated = await fetch(publicOrigin + '/auth/sign-in/email', { method: 'POST', headers: { origin: publicOrigin, 'content-type': 'application/json' }, body: JSON.stringify({ email: config.identity.ownerEmail, password }) });
    expect(authenticated.ok).toBe(true); await authenticated.body?.cancel();
    const cookie = authenticated.headers.getSetCookie().map(value => value.split(';')[0]).join('; ');
    response = await entry('?host=alpha.agxbridge.test&next=%2F%3Fx%3D1', { cookie });
    expect(response.status).toBe(303); expect(response.headers.get('location')).toBe('https://alpha.agxbridge.test/_axbridge/session?grant=g-2&next=%2F%3Fx%3D1'); await response.body?.cancel();
    response = await entry('?host=beta.agxbridge.test&next=%2F', { cookie }); expect(response.status).toBe(403); await response.body?.cancel();
    expect(grants.map(g => g.subject !== null)).toEqual([false, true, true]);
    // The public listener forwards app hostnames only when an app route is active, and never to the identity component.
    const appHostRequest = await fetch(publicOrigin + '/', { headers: { host: 'alpha.agxbridge.test' }, redirect: 'manual' }); expect(appHostRequest.status).toBe(503); await appHostRequest.body?.cancel();
    const foreign = await fetch(publicOrigin + '/', { headers: { host: 'alpha.other.test' }, redirect: 'manual' }); expect(foreign.status).toBe(403); await foreign.body?.cancel();
  } finally { for (const close of cleanup.reverse()) await close(); await rm(root, { recursive: true, force: true }); }
}, 45000);
