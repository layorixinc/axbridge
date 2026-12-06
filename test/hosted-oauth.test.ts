import { memoryCatalog } from './helpers/bridge-catalog';
import { expect, test } from 'bun:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomPKCECodeVerifier, calculatePKCECodeChallenge } from 'openid-client';
import { createVault } from '../src/secrets/vault';
import { openCredentialStore } from '../src/storage/credential-store';
import { createCredentialAuthority } from '../src/identity/authority';
import { openBetterAuthIdentity } from '../src/identity/better-auth';
import { createHostTokenPolicy, startHostIdentityServer } from '../src/app/host-identity';
import { startHostListener } from '../src/app/listener';
import { freePort } from '../src/tunnel/native-http';

// Real provider, private filesystem state and HTTP. No external account, native engine or mocked authorization.
test('owner code/PKCE/consent and rotated refresh yield bridge-only policy; revoke stops existing and future access', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-owner-oauth-')), port = await freePort(), origin = `http://127.0.0.1:${port}`;
  const issuer = origin + '/auth', resource = origin + '/b/alpha/mcp', callback = origin + '/callback';
  const password = crypto.randomUUID(), email = 'oauth-owner@axbridge.invalid';
  const vault = await createVault({ directory: join(root, 'vault'), passphrase: crypto.randomUUID() });
  const catalog = openCredentialStore(join(root, 'credentials.sqlite'));
  let identity: Awaited<ReturnType<typeof openBetterAuthIdentity>> | undefined;
  let authority: ReturnType<typeof createCredentialAuthority> | undefined;
  let backend: Awaited<ReturnType<typeof startHostIdentityServer>> | undefined;
  let listener: Awaited<ReturnType<typeof startHostListener>> | undefined;
  try {
    identity = await openBetterAuthIdentity({ directory: join(root, 'identity'), issuer, secret: crypto.randomUUID(), owner: { email, password }, vault,
      ownerResource: 'https://owner.example/resource', connectorResource: 'https://connector.example/resource', initialize: true, allowLoopbackHttp: true,
      hostedResources: [resource], hostedClients: [{ id: 'test', name: 'Reviewed test client', redirectUris: [callback], applicationType: 'native' }] });
    const instance = identity;
    authority = createCredentialAuthority({ store: catalog, allowLoopbackHttp: true, ownerBridges: () => ['alpha'],
      trust: [{ use: 'agent', issuer, audience: 'https://owner.example/resource', jwksUrl: issuer + '/jwks', algorithms: ['RS256'] },
        { use: 'agent', issuer, audience: resource, jwksUrl: issuer + '/jwks', algorithms: ['RS256'] }],
      jwksFetch: (url, request) => instance.handler(new Request(url, request)) });
    const policy = await createHostTokenPolicy(identity, authority, catalog, memoryCatalog('owner', ['alpha']));
    backend = startHostIdentityServer({ publicOrigin: origin, identity, policy, ready: () => true });
    listener = await startHostListener({ publicOrigin: origin, port, identity: backend.url });
    const clientId = identity.hostedClients[0]!.clientId;
    const discovery = await fetch(origin + '/.well-known/oauth-authorization-server/auth');
    expect(discovery.status).toBe(200);
    const metadata = await discovery.json() as { token_endpoint_auth_methods_supported: string[]; code_challenge_methods_supported: string[] };
    expect(metadata.token_endpoint_auth_methods_supported).toContain('none'); expect(metadata.code_challenge_methods_supported).toContain('S256');
    const prm = await fetch(origin + '/.well-known/oauth-protected-resource/b/alpha/mcp');
    expect((await prm.json() as { resource: string }).resource).toBe(resource);
    let cookie = '';
    const json = (body: unknown) => ({ method: 'POST', headers: { origin, cookie, 'content-type': 'application/json' }, body: JSON.stringify(body), redirect: 'manual' as const });
    const code = async (scope = 'bridge:access offline_access', redirectUri = callback) => {
      const verifier = randomPKCECodeVerifier(), state = crypto.randomUUID();
      const params = new URLSearchParams({ client_id: clientId, response_type: 'code', redirect_uri: redirectUri, scope, resource,
        code_challenge: await calculatePKCECodeChallenge(verifier), code_challenge_method: 'S256', state, prompt: 'consent' });
      const initial = await fetch(origin + '/auth/oauth2/authorize?' + params, { headers: { cookie }, redirect: 'manual' });
      expect([302, 303]).toContain(initial.status);
      let location = new URL(initial.headers.get('location')!, origin);
      if (location.pathname === '/auth/login') {
        expect((await fetch(location)).status).toBe(200);
        const login = await fetch(origin + '/auth/sign-in/email', json({ email, password, oauth_query: location.search.slice(1) }));
        expect(login.status).toBe(200); cookie = login.headers.getSetCookie().map(value => value.split(';')[0]).join('; ');
        location = new URL((await login.json() as { url: string }).url, origin);
      }
      expect(location.pathname).toBe('/auth/consent');
      const screen = await fetch(location, { headers: { cookie } }); expect(screen.status).toBe(200);
      expect(await screen.text()).toContain('Reviewed test client');
      const wrapped = new URL(origin + '/auth/consent');
      wrapped.searchParams.set('oauth_query', location.search.slice(1));
      expect((await fetch(wrapped, { headers: { cookie } })).status).toBe(200);
      wrapped.searchParams.set('resource', 'https://attacker.invalid/mcp');
      expect((await fetch(wrapped, { headers: { cookie } })).status).toBe(403);
      const tampered = new URL(location); tampered.searchParams.set('redirect_uri', 'https://attacker.invalid/callback');
      expect((await fetch(tampered, { headers: { cookie } })).status).toBe(403);
      const consent = await fetch(origin + '/auth/oauth2/consent', json({ accept: true, oauth_query: location.search.slice(1) }));
      expect(consent.status).toBe(200);
      const returned = new URL((await consent.json() as { url: string }).url); expect(returned.searchParams.get('state')).toBe(state);
      return { verifier, code: returned.searchParams.get('code')! };
    };
    const exchange = (body: Record<string, string>) => fetch(origin + '/auth/oauth2/token', { method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: clientId, ...body }) });
    const invalid = await code();
    expect((await exchange({ grant_type: 'authorization_code', code: invalid.code, code_verifier: randomPKCECodeVerifier(), redirect_uri: callback, resource })).status).toBe(400);
    const approved = await code();
    const response = await exchange({ grant_type: 'authorization_code', code: approved.code, code_verifier: approved.verifier, redirect_uri: callback, resource });
    expect(response.status).toBe(200);
    const token = await response.json() as { access_token: string; refresh_token: string };
    const lease = await authority.verify({ use: 'agent', authorization: 'Bearer ' + token.access_token });
    expect(lease?.bridgeIds).toEqual(['alpha']); expect(lease?.capabilities).toEqual(['bridge:access']);
    expect(await authority.verify({ use: 'connector', token: token.access_token })).toBeNull();
    const refreshed = await exchange({ grant_type: 'refresh_token', refresh_token: token.refresh_token, resource });
    expect(refreshed.status).toBe(200);
    const renewed = await refreshed.json() as { access_token: string; refresh_token: string };
    expect(renewed.refresh_token).not.toBe(token.refresh_token);
    const freshLease = await authority.verify({ use: 'agent', authorization: 'Bearer ' + renewed.access_token }); expect(freshLease).not.toBeNull();
    expect((await exchange({ grant_type: 'refresh_token', refresh_token: token.refresh_token, resource })).status).toBe(400);
    const foreign = await fetch(origin + '/owner/hosted-clients/revoke', { ...json({ profileId: 'test' }), headers: { origin: 'https://attacker.invalid', cookie, 'content-type': 'application/json' } });
    expect(foreign.status).toBe(403); expect(freshLease!.revoked.aborted).toBe(false);
    const revoked = await fetch(origin + '/owner/hosted-clients/revoke', json({ profileId: 'test' })); expect(revoked.status).toBe(200);
    expect(lease!.revoked.aborted).toBe(true); expect(freshLease!.revoked.aborted).toBe(true);
    expect(await authority.verify({ use: 'agent', authorization: 'Bearer ' + renewed.access_token })).toBeNull();
    expect((await exchange({ grant_type: 'refresh_token', refresh_token: renewed.refresh_token, resource })).status).not.toBe(200);
    const escalation = await exchange({ grant_type: 'client_credentials', scope: 'bridge:manage' }); expect(escalation.status).not.toBe(200);
  } finally { await listener?.close(); await backend?.close(); authority?.close(); await identity?.close(); catalog.close(); await vault.close(); await rm(root, { recursive: true, force: true }); }
}, 90000);

// Claude's current connector flow ignores resource metadata and uses the MCP fallback endpoints at the origin root, without a resource indicator.
test('root fallback metadata and endpoints complete code/PKCE/token without a resource parameter and still yield the hosted-resource policy', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-root-fallback-')), port = await freePort(), origin = `http://127.0.0.1:${port}`;
  const issuer = origin + '/auth', resource = origin + '/mcp', callback = origin + '/callback';
  const password = crypto.randomUUID(), email = 'fallback-owner@axbridge.invalid';
  const vault = await createVault({ directory: join(root, 'vault'), passphrase: crypto.randomUUID() });
  const catalog = openCredentialStore(join(root, 'credentials.sqlite'));
  let identity: Awaited<ReturnType<typeof openBetterAuthIdentity>> | undefined, authority: ReturnType<typeof createCredentialAuthority> | undefined;
  let backend: Awaited<ReturnType<typeof startHostIdentityServer>> | undefined, listener: Awaited<ReturnType<typeof startHostListener>> | undefined;
  try {
    identity = await openBetterAuthIdentity({ directory: join(root, 'identity'), issuer, secret: crypto.randomUUID(), owner: { email, password }, vault,
      ownerResource: 'https://owner.example/resource', connectorResource: 'https://connector.example/resource', initialize: true, allowLoopbackHttp: true,
      hostedResources: [resource], hostedClients: [{ id: 'test', name: 'Reviewed test client', redirectUris: [callback], applicationType: 'native' }] });
    const instance = identity;
    authority = createCredentialAuthority({ store: catalog, allowLoopbackHttp: true, ownerBridges: () => ['alpha'],
      trust: [{ use: 'agent', issuer, audience: 'https://owner.example/resource', jwksUrl: issuer + '/jwks', algorithms: ['RS256'] }, { use: 'agent', issuer, audience: resource, jwksUrl: issuer + '/jwks', algorithms: ['RS256'] }], jwksFetch: (url, request) => instance.handler(new Request(url, request)) });
    const policy = await createHostTokenPolicy(identity, authority, catalog, memoryCatalog('owner', ['alpha']));
    backend = startHostIdentityServer({ publicOrigin: origin, identity, policy, ready: () => true });
    listener = await startHostListener({ publicOrigin: origin, port, identity: backend.url });
    const clientId = identity.hostedClients[0]!.clientId;
    for (const path of ['/.well-known/oauth-authorization-server', '/.well-known/openid-configuration']) {
      const response = await fetch(origin + path); expect(response.status).toBe(200);
      const metadata = await response.json() as { issuer: string; authorization_endpoint: string; token_endpoint: string };
      expect(metadata.issuer).toBe(issuer); expect(metadata.authorization_endpoint).toBe(issuer + '/oauth2/authorize'); expect(metadata.token_endpoint).toBe(issuer + '/oauth2/token');
    }
    expect((await fetch(origin + '/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status).toBe(404);
    let cookie = '';
    const json = (body: unknown) => ({ method: 'POST', headers: { origin, cookie, 'content-type': 'application/json' }, body: JSON.stringify(body), redirect: 'manual' as const });
    const verifier = randomPKCECodeVerifier(), state = crypto.randomUUID();
    const params = new URLSearchParams({ client_id: clientId, response_type: 'code', redirect_uri: callback, scope: 'bridge:access',
      code_challenge: await calculatePKCECodeChallenge(verifier), code_challenge_method: 'S256', state });
    const hop = await fetch(origin + '/authorize?' + params, { redirect: 'manual' });
    expect(hop.status).toBe(302); const canonical = new URL(hop.headers.get('location')!, origin);
    expect(canonical.pathname).toBe('/auth/oauth2/authorize'); expect(canonical.searchParams.get('code_challenge')).toBe(params.get('code_challenge'));
    expect(canonical.searchParams.has('resource')).toBe(false); // the default is applied at the canonical endpoint, where metadata-following clients arrive without it too
    const initial = await fetch(canonical, { redirect: 'manual' });
    expect([302, 303]).toContain(initial.status);
    let location = new URL(initial.headers.get('location')!, origin); expect(location.pathname).toBe('/auth/login');
    const login = await fetch(origin + '/auth/sign-in/email', json({ email, password, oauth_query: location.search.slice(1) }));
    expect(login.status).toBe(200); cookie = login.headers.getSetCookie().map(value => value.split(';')[0]).join('; ');
    location = new URL((await login.json() as { url: string }).url, origin); expect(location.pathname).toBe('/auth/consent');
    const consent = await fetch(origin + '/auth/oauth2/consent', json({ accept: true, oauth_query: location.search.slice(1) })); expect(consent.status).toBe(200);
    const returned = new URL((await consent.json() as { url: string }).url); expect(returned.searchParams.get('state')).toBe(state);
    const token = await fetch(origin + '/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: clientId, grant_type: 'authorization_code', code: returned.searchParams.get('code')!, code_verifier: verifier, redirect_uri: callback }) });
    expect(token.status).toBe(200);
    const issued = await token.json() as { access_token: string };
    const lease = await authority.verify({ use: 'agent', authorization: 'Bearer ' + issued.access_token });
    expect(lease?.bridgeIds).toEqual(['alpha']); expect(lease?.capabilities).toEqual(['bridge:access']);
  } finally { await listener?.close(); await backend?.close(); authority?.close(); await identity?.close(); catalog.close(); await vault.close(); await rm(root, { recursive: true, force: true }); }
}, 90000);
