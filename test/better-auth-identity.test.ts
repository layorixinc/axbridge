import { afterEach, expect, test } from 'bun:test';
import { Database } from 'bun:sqlite';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import * as oidc from 'openid-client';
import { openBetterAuthIdentity } from '../src/identity/better-auth';
import { createVault } from '../src/secrets/vault';
import { openCredentialStore } from '../src/storage/credential-store';
import { createCredentialAuthority } from '../src/identity/authority';
import { protectedIssuerFetch } from '../src/connector/issuer';
import type { IssuerClient } from '../src/connector/enrollment-records';

const cleanup: Array<() => unknown | Promise<unknown>> = [];
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close(); });
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-better-auth-test-')); cleanup.push(() => rm(root, { recursive: true, force: true }));
  const vault = await createVault({ directory: join(root, 'vault'), passphrase: crypto.randomUUID() }); cleanup.push(() => vault.close());
  let identity: Awaited<ReturnType<typeof openBetterAuthIdentity>> | undefined;
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: request => identity ? identity.handler(request) : new Response(null, { status: 503 }) });
  cleanup.push(() => server.stop(true));
  const issuer = `http://127.0.0.1:${server.port}/auth`;
  const options = { directory: join(root, 'identity'), issuer, secret: crypto.randomUUID() + crypto.randomUUID(),
    owner: { email: 'owner@axbridge.invalid', password: crypto.randomUUID() },
    ownerResource: 'https://management.axbridge.invalid', connectorResource: 'https://connector.axbridge.invalid',
    vault, initialize: true, allowLoopbackHttp: true };
  identity = await openBetterAuthIdentity(options); cleanup.push(() => identity?.close());
  const catalog = openCredentialStore(join(root, 'credentials.sqlite')); cleanup.push(() => catalog.close());
  const authority = createCredentialAuthority({ store: catalog, allowLoopbackHttp: true, trust: [
    { issuer, use: 'agent', audience: options.ownerResource, jwksUrl: issuer + '/jwks', algorithms: ['RS256'] },
    { issuer, use: 'connector', audience: options.connectorResource, jwksUrl: issuer + '/jwks', algorithms: ['RS256'] },
  ] }); cleanup.push(() => authority.close());
  return { root, identity, options, authority, catalog, issuer, async reopen() {
    await identity!.close(); identity = await openBetterAuthIdentity({ ...options, initialize: false }); return identity;
  } };
}

test('steady token renewal crosses rate windows without accumulating a lifetime quota', async () => {
  const f = await fixture();
  const database = new Database(join(f.root, 'identity', 'identity.sqlite'));
  try {
    // Advance only the persisted limiter's clock domain; JWT/session clocks stay real.
    for (let i = 0; i < 25; i++) {
      database.exec('UPDATE rateLimit SET lastRequest = lastRequest - 40000');
      const token = await f.identity.ownerAccessToken();
      expect((await f.authority.inspectIssuerToken('agent', token))?.aud).toBe(f.options.ownerResource);
    }
    // A fresh burst must still be limited, including after reopening the identity.
    const reopened = await f.reopen();
    let limited = false;
    for (let i = 0; i < 21; i++) {
      try { await reopened.ownerAccessToken(); }
      catch (error) {
        expect(error).toMatchObject({ status: 429, code: 'identity_token_rate_limited' });
        limited = true; break;
      }
    }
    expect(limited).toBe(true);
    const saturated = await f.reopen();
    await expect(saturated.ownerAccessToken()).rejects.toMatchObject({ status: 429, code: 'identity_token_rate_limited' });
    database.exec('UPDATE rateLimit SET lastRequest = lastRequest - 60001');
    expect((await f.authority.inspectIssuerToken('agent', await saturated.ownerAccessToken()))?.aud).toBe(f.options.ownerResource);
  } finally { database.close(); }
}, 30000);

test('real Better Auth issues purpose-bound JWTs and deleted clients cannot renew across restart', async () => {
  const f = await fixture();
  const owner = await f.authority.inspectIssuerToken('agent', await f.identity.ownerAccessToken());
  expect(owner?.scope.split(' ').sort()).toEqual(['bridge:access', 'bridge:manage']);
  let receipt: IssuerClient | undefined;
  const connector = await f.identity.connectors.provision(crypto.randomUUID(), value => { receipt = value; });
  const evidence = await f.authority.inspectIssuerToken('connector', connector.accessToken);
  expect(evidence?.client_id).toBe(connector.clientId);
  expect(evidence?.aud).toBe(f.options.connectorResource);
  expect(await f.authority.inspectIssuerToken('agent', connector.accessToken)).toBeNull();
  const provider = await oidc.discovery(new URL(f.issuer), connector.clientId, connector.clientSecret, undefined,
    { [oidc.customFetch]: protectedIssuerFetch(f.issuer, true), execute: [oidc.allowInsecureRequests] });
  const reopened = await f.reopen();
  const renewed = await oidc.clientCredentialsGrant(provider, { resource: f.options.connectorResource, scope: 'connector:connect' });
  expect((await f.authority.inspectIssuerToken('connector', renewed.access_token))?.client_id).toBe(connector.clientId);
  await reopened.connectors.remove(receipt!);
  await reopened.connectors.remove(receipt!); // Recovery after deletion but before the durable cleanup receipt.
  await expect(oidc.clientCredentialsGrant(provider, { resource: f.options.connectorResource, scope: 'connector:connect' })).rejects.toBeInstanceOf(oidc.ResponseBodyError);
}, 30000);

test('untrusted registration and cross-purpose machine scopes fail without granting host access', async () => {
  const f = await fixture();
  let invalid: unknown;
  try { await openBetterAuthIdentity({ ...f.options, issuer: f.options.secret }); } catch (error) { invalid = error; }
  expect(invalid).toBeInstanceOf(TypeError);
  expect(JSON.stringify(invalid)).not.toContain(f.options.secret);
  for (const path of ['/oauth2/register', '/oauth2/create-client', '/admin/oauth2/create-client', '/sign-up/email', '/token']) {
    const denied = await fetch(f.issuer + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(denied.status).toBe(404); await denied.body?.cancel();
  }
  const connector = await f.identity.connectors.provision(crypto.randomUUID(), () => {});
  const provider = await oidc.discovery(new URL(f.issuer), connector.clientId, connector.clientSecret, undefined,
    { [oidc.customFetch]: protectedIssuerFetch(f.issuer, true), execute: [oidc.allowInsecureRequests] });
  for (const parameters of [
    { resource: f.options.ownerResource, scope: 'bridge:manage' },
    { resource: f.options.connectorResource, scope: 'bridge:manage' },
  ]) await expect(oidc.clientCredentialsGrant(provider, parameters)).rejects.toBeInstanceOf(oidc.ResponseBodyError);
  expect(await f.authority.verify({ use: 'connector', token: connector.accessToken })).toBeNull();
}, 30000);

test('slow token uploads consume admission slots before their bodies are read', async () => {
  const f = await fixture(), streams: ReadableStreamDefaultController<Uint8Array>[] = [], requests: Promise<Response>[] = [];
  try {
    for (let i = 0; i < 32; i++) {
      const body = new ReadableStream<Uint8Array>({ start(controller) { streams.push(controller); } });
      requests.push(f.identity.handler(new Request(f.issuer + '/oauth2/token', { method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' }, body })));
    }
    const denied = await f.identity.handler(new Request(f.issuer + '/oauth2/token', { method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'grant_type=client_credentials' }));
    expect(denied.status).toBe(429);
  } finally {
    for (const stream of streams) { try { stream.close(); } catch { /* A deadline may already have cancelled it. */ } }
    for (const response of await Promise.all(requests)) await response.body?.cancel();
  }
}, 30000);
