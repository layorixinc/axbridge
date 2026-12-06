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
