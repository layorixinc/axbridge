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
import { evaluateBridgeAccess } from '../src/bridge/policy';
import { freePort } from '../src/tunnel/native-http';
import { credentialPrincipalId } from '../src/identity/records';

test('members store is durable, bridge-scoped and revocable', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-members-store-'));
  try {
    const store = openCredentialStore(join(root, 'credentials.sqlite'));
    const member = store.members.add('alpha', { issuer: 'https://issuer.example/auth', subject: 'user-b' }, 'b@axbridge.invalid');
    expect(store.members.isMember('alpha', member.principalId)).toBe(true);
    expect(store.members.isMember('beta', member.principalId)).toBe(false);
    expect(() => store.members.add('alpha', { issuer: 'https://issuer.example/auth', subject: 'user-b' }, 'b@axbridge.invalid')).toThrow();
    store.close();
    const reopened = openCredentialStore(join(root, 'credentials.sqlite'));
    expect(reopened.members.list('alpha').map(m => m.email)).toEqual(['b@axbridge.invalid']);
    reopened.members.revoke('alpha', member.principalId);
    expect(reopened.members.isMember('alpha', member.principalId)).toBe(false);
    expect(reopened.members.list('alpha')[0]?.revokedAt).not.toBeNull();
    reopened.close();
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('bridge access admits active members and only the owner otherwise', () => {
  const registration = { id: 'alpha', ownerId: 'owner', connectorId: 'c', desiredState: 'published' as const, revision: 1 };
  const lease = { binding: { bridgeId: 'alpha', connectorId: 'c', bridgeRevision: 1, generation: 1, forwardPort: 40000, upstream: 'http://127.0.0.1:40000/mcp' }, invalidated: new AbortController().signal };
  const credential = (id: string) => ({ credentialId: 'x', principal: { id }, use: 'agent' as const, capabilities: ['bridge:access' as const], bridgeIds: ['alpha'], expiresAt: Date.now() + 60000, revoked: new AbortController().signal });
  expect(evaluateBridgeAccess(registration, lease, credential('owner'), Date.now())).toBe('allowed');
  expect(evaluateBridgeAccess(registration, lease, credential('member'), Date.now())).toBe('forbidden');
  expect(evaluateBridgeAccess(registration, lease, credential('member'), Date.now(), { isMember: (bridge, principal) => bridge === 'alpha' && principal === 'member' })).toBe('allowed');
  expect(evaluateBridgeAccess(registration, lease, credential('stranger'), Date.now(), { isMember: () => false })).toBe('forbidden');
});

test('an owner-created member completes the real hosted PKCE flow as its own principal; non-members cannot consent; revocation ends access', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-member-oauth-')), port = await freePort(), origin = `http://127.0.0.1:${port}`;
  const issuer = origin + '/auth', resource = origin + '/b/alpha/mcp', callback = origin + '/callback';
  const ownerPassword = crypto.randomUUID(), ownerEmail = 'member-owner@axbridge.invalid', memberPassword = crypto.randomUUID(), memberEmail = 'member-b@axbridge.invalid';
  const vault = await createVault({ directory: join(root, 'vault'), passphrase: crypto.randomUUID() });
  const catalog = openCredentialStore(join(root, 'credentials.sqlite'));
  let identity: Awaited<ReturnType<typeof openBetterAuthIdentity>> | undefined, authority: ReturnType<typeof createCredentialAuthority> | undefined;
  let backend: Awaited<ReturnType<typeof startHostIdentityServer>> | undefined, listener: Awaited<ReturnType<typeof startHostListener>> | undefined;
  try {
    identity = await openBetterAuthIdentity({ directory: join(root, 'identity'), issuer, secret: crypto.randomUUID(), owner: { email: ownerEmail, password: ownerPassword }, vault,
      ownerResource: 'https://owner.example/resource', connectorResource: 'https://connector.example/resource', initialize: true, allowLoopbackHttp: true,
      hostedResources: [resource], hostedClients: [{ id: 'test', name: 'Reviewed test client', redirectUris: [callback], applicationType: 'native' }],
      admitSubject: (subject, res) => res === resource && catalog.members.isMember('alpha', credentialPrincipalId({ issuer, subject })) });
    const instance = identity;
    authority = createCredentialAuthority({ store: catalog, allowLoopbackHttp: true, ownerBridges: () => ['alpha'],
      trust: [{ use: 'agent', issuer, audience: 'https://owner.example/resource', jwksUrl: issuer + '/jwks', algorithms: ['RS256'] },
        { use: 'agent', issuer, audience: resource, jwksUrl: issuer + '/jwks', algorithms: ['RS256'] }],
      jwksFetch: (url, request) => instance.handler(new Request(url, request)) });
    const policy = await createHostTokenPolicy(identity, authority, catalog, memoryCatalog('owner', ['alpha']));
    backend = startHostIdentityServer({ publicOrigin: origin, identity, policy, ready: () => true });
    listener = await startHostListener({ publicOrigin: origin, port, identity: backend.url });
    const clientId = identity.hostedClients[0]!.clientId;
    const signIn = async (email: string, password: string, oauthQuery?: string) => {
      const response = await fetch(origin + '/auth/sign-in/email', { method: 'POST', headers: { origin, 'content-type': 'application/json' }, body: JSON.stringify({ email, password, ...(oauthQuery ? { oauth_query: oauthQuery } : {}) }) });
      return { status: response.status, cookie: response.headers.getSetCookie().map(v => v.split(';')[0]).join('; '), body: response.status === 200 ? await response.json() as { url?: string } : null };
    };
    const owner = await signIn(ownerEmail, ownerPassword); expect(owner.status).toBe(200);
    // Anonymous and member sessions cannot create members; the owner can.
    expect((await fetch(origin + '/owner/members', { method: 'POST', headers: { origin, 'content-type': 'application/json' }, body: JSON.stringify({ bridgeId: 'alpha', email: memberEmail, password: memberPassword }) })).status).toBe(401);
    const created = await fetch(origin + '/owner/members', { method: 'POST', headers: { origin, cookie: owner.cookie, 'content-type': 'application/json' }, body: JSON.stringify({ bridgeId: 'alpha', email: memberEmail, password: memberPassword }) });
    expect(created.status).toBe(201);
    const member = await created.json() as { principalId: string; email: string };
    expect(member.principalId).not.toBe(credentialPrincipalId({ issuer, subject: identity.ownerSubject }));
    const listed = await fetch(origin + '/owner/members', { headers: { cookie: owner.cookie } });
    expect((await listed.json() as { members: Array<{ principalId: string }> }).members.map(m => m.principalId)).toEqual([member.principalId]);
    const authorize = async (email: string, password: string) => {
      const verifier = randomPKCECodeVerifier();
      const params = new URLSearchParams({ client_id: clientId, response_type: 'code', redirect_uri: callback, scope: 'bridge:access offline_access', resource,
        code_challenge: await calculatePKCECodeChallenge(verifier), code_challenge_method: 'S256', state: crypto.randomUUID(), prompt: 'consent' });
      const initial = await fetch(origin + '/auth/oauth2/authorize?' + params, { redirect: 'manual' });
      const location = new URL(initial.headers.get('location')!, origin); expect(location.pathname).toBe('/auth/login');
      const login = await signIn(email, password, location.search.slice(1)); expect(login.status).toBe(200);
      const consentUrl = new URL(login.body!.url!, origin);
      const screen = await fetch(consentUrl, { headers: { cookie: login.cookie } });
      if (screen.status !== 200) return { status: screen.status };
      const consent = await fetch(origin + '/auth/oauth2/consent', { method: 'POST', headers: { origin, cookie: login.cookie, 'content-type': 'application/json' }, body: JSON.stringify({ accept: true, oauth_query: consentUrl.search.slice(1) }) });
      if (consent.status !== 200) return { status: consent.status };
      const code = new URL((await consent.json() as { url: string }).url).searchParams.get('code')!;
      const token = await fetch(origin + '/auth/oauth2/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ client_id: clientId, grant_type: 'authorization_code', code, code_verifier: verifier, redirect_uri: callback, resource }) });
      return { status: token.status, token: token.status === 200 ? (await token.json() as { access_token: string }).access_token : undefined };
    };
    const memberToken = await authorize(memberEmail, memberPassword);
    expect(memberToken.status).toBe(200);
    const lease = await authority.verify({ use: 'agent', authorization: 'Bearer ' + memberToken.token });
    expect(lease?.principal.id).toBe(member.principalId); expect(lease?.bridgeIds).toEqual(['alpha']); expect(lease?.capabilities).toEqual(['bridge:access']);
    const registration = { id: 'alpha', ownerId: credentialPrincipalId({ issuer, subject: identity.ownerSubject }), connectorId: 'c', desiredState: 'published' as const, revision: 1 };
    const binding = { binding: { bridgeId: 'alpha', connectorId: 'c', bridgeRevision: 1, generation: 1, forwardPort: 40000, upstream: 'http://127.0.0.1:40000/mcp' }, invalidated: new AbortController().signal };
    expect(evaluateBridgeAccess(registration, binding, lease!, Date.now(), catalog.members)).toBe('allowed');
    // A framework account that is not a member of the bridge cannot consent to it.
    const stranger = await fetch(origin + '/owner/members', { method: 'POST', headers: { origin, cookie: owner.cookie, 'content-type': 'application/json' }, body: JSON.stringify({ bridgeId: 'beta', email: 'stranger@axbridge.invalid', password: memberPassword }) });
    expect(stranger.status).toBe(400); // beta is not a reviewed bridge of this host
    const revoked = await fetch(origin + '/owner/members/revoke', { method: 'POST', headers: { origin, cookie: owner.cookie, 'content-type': 'application/json' }, body: JSON.stringify({ bridgeId: 'alpha', principalId: member.principalId }) });
    expect(revoked.status).toBe(200);
    expect(lease!.revoked.aborted).toBe(true);
    expect(await authority.verify({ use: 'agent', authorization: 'Bearer ' + memberToken.token })).toBeNull();
    expect((await authorize(memberEmail, memberPassword)).status).toBe(403);
  } finally { await listener?.close(); await backend?.close(); authority?.close(); await identity?.close(); catalog.close(); await vault.close(); await rm(root, { recursive: true, force: true }); }
}, 120000);
