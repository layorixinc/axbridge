import { afterEach, expect, test } from 'bun:test';
import { startHostGateway } from '../src/app/host';
import type { BridgeRegistration } from '../src/bridge/model';
import type { BindingLease } from '../src/bridge/ports';
import type { CredentialLease, PresentedCredential } from '../src/identity/credentials';

const cleanup: Array<() => Promise<void>> = [];
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close(); });

async function fixture() {
  const credentialRevoked = new AbortController(), bindingRevoked = new AbortController();
  const streamCancelled = Promise.withResolvers<void>();
  const state: { contacts: number; mutations: number; stream: boolean; lastAppView?: string } = { contacts: 0, mutations: 0, stream: false };
  const origin = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch(request) {
    state.contacts++; state.lastAppView = request.headers.get('x-axbridge-app-view') ?? undefined;
    if (request.headers.get('authorization') !== 'Bearer upstream-private') return new Response(null, { status: 401 });
    if (request.method === 'POST') { state.mutations++; return new Response(null, { status: 204 }); }
    if (state.stream) return new Response(new ReadableStream({
      start(controller) { controller.enqueue(new TextEncoder().encode('data: private\n\n')); },
      cancel() { streamCancelled.resolve(); },
    }), { headers: { 'content-type': 'text/event-stream' } });
    return Response.json({ documentId: 'owner-document', revision: 3 });
  } });
  cleanup.push(async () => { await origin.stop(true); });
  let registration: BridgeRegistration | null = { id: 'alpha', ownerId: 'owner', connectorId: 'connector', desiredState: 'published', revision: 1 };
  let binding: BindingLease | null = {
    binding: { bridgeId: 'alpha', connectorId: 'connector', bridgeRevision: 1, generation: 1, forwardPort: origin.port!, upstream: `http://127.0.0.1:${origin.port}/mcp` },
    invalidated: bindingRevoked.signal, upstreamAuthorization: 'Bearer upstream-private',
  };
  const owner: CredentialLease = {
    credentialId: 'owner-credential', principal: { id: 'owner' }, use: 'agent', capabilities: ['bridge:access'],
    bridgeIds: ['alpha'], expiresAt: Date.now() + 60_000, revoked: credentialRevoked.signal,
  };
  const credentials = new Map<string, CredentialLease>([['Bearer owner', owner]]);
  let verification: ((presented: PresentedCredential) => Promise<CredentialLease | null>) | undefined;
  let appViews: { grant(input: { principalId: string; bridgeId: string; appHost: string }): string } | undefined;
  const reports: Array<{ event: string; fields: Record<string, string | number> }> = [];
  const host = await startHostGateway({
    role: 'host', publicOrigin: 'https://gateway.test', listen: { hostname: '127.0.0.1', port: 0 },
    stateDirectory: '.', limits: { maxConcurrent: 4, maxBodyBytes: 4096, maxDurationMs: 5000 }, appHostSuffix: 'gateway.test',
  }, {
    bridges: { get: id => id === 'alpha' ? registration : null },
    bindings: { get: id => id === 'alpha' ? binding : null },
    credentials: { verify: async presented => verification ? verification(presented)
      : presented.use === 'agent' ? credentials.get(presented.authorization) ?? null : null },
    report: (event, fields) => { reports.push({ event, fields }); },
    appViews: { grant: input => appViews ? appViews.grant(input) : 'unset-0123456789abcdef' },
  });
  cleanup.push(() => host.close());
  const url = `http://127.0.0.1:${host.address.port}/b/alpha/mcp`;
  return {
    state, host, url, owner, credentials, credentialRevoked, bindingRevoked, streamCancelled, reports,
    get registration() { return registration; }, set registration(value) { registration = value; },
    get binding() { return binding; }, set binding(value) { binding = value; },
    set verification(value: ((presented: PresentedCredential) => Promise<CredentialLease | null>) | undefined) { verification = value; },
    set appViews(value: { grant(input: { principalId: string; bridgeId: string; appHost: string }): string } | undefined) { appViews = value; },
  };
}

const headers = { host: 'gateway.test', authorization: 'Bearer owner' };

test('composed host forwards an owner request with a separate upstream credential', async () => {
  const f = await fixture();
  expect(await (await fetch(f.url, { headers })).json()).toEqual({ documentId: 'owner-document', revision: 3 });
  expect((await fetch(f.url, { method: 'POST', headers })).status).toBe(204);
  expect(f.state.mutations).toBe(1);
});

test('a different principal cannot mutate the owner bridge even with a forged actor header', async () => {
  const f = await fixture();
  f.credentials.set('Bearer stranger', { ...f.owner, credentialId: 'stranger', principal: { id: 'stranger' } });
  const response = await fetch(f.url, { method: 'POST', headers: { ...headers, authorization: 'Bearer stranger', 'x-user-id': 'owner' } });
  expect(response.status).toBe(401);
  expect(response.headers.get('www-authenticate')).toBe('Bearer resource_metadata="https://gateway.test/.well-known/oauth-protected-resource/b/alpha/mcp", scope="bridge:access"');
  expect(f.state.contacts).toBe(0);
  expect(f.state.mutations).toBe(0);
});

test('wrong credential use, bridge scope, expiry and revocation fail without upstream access', async () => {
  const f = await fixture();
  const wrong: CredentialLease[] = [
    { ...f.owner, use: 'connector' },
    { ...f.owner, bridgeIds: ['other'] },
    { ...f.owner, capabilities: ['bridge:manage'] },
    { ...f.owner, expiresAt: 1 },
    { ...f.owner, revoked: AbortSignal.abort() },
  ];
  for (const credential of wrong) {
    f.credentials.set('Bearer invalid', credential);
    expect((await fetch(f.url, { method: 'POST', headers: { ...headers, authorization: 'Bearer invalid' } })).status).toBe(401);
  }
  expect(f.state.contacts).toBe(0);
});

test('unconfirmed, mismatched and stale native bindings cannot select a live loopback service', async () => {
  const f = await fixture();
  const ready = f.binding!;
  const candidates: Array<BindingLease | null> = [null,
    { ...ready, binding: { ...ready.binding, connectorId: 'someone-else' } },
    { ...ready, binding: { ...ready.binding, bridgeRevision: 2 } },
    { ...ready, binding: { ...ready.binding, generation: 0 } },
    { ...ready, binding: { ...ready.binding, forwardPort: ready.binding.forwardPort + 1 } },
  ];
  for (const candidate of candidates) {
    f.binding = candidate;
    const response = await fetch(f.url, { method: 'POST', headers });
    expect(response.ok).toBe(false);
  }
  expect(f.state.contacts).toBe(0);
  // Each refusal is reported with bridge, status and a reason, never the credential.
  const rejected = f.reports.filter(r => r.event === 'route_rejected' || r.event === 'request_rejected');
  expect(rejected.map(r => [r.event, r.fields.status, r.fields.reason])).toEqual([['route_rejected', 503, 'connector_not_bound'], ['route_rejected', 503, 'binding_stale'], ['route_rejected', 503, 'binding_stale'], ['request_rejected', 401, 'unauthorized'], ['route_rejected', 503, 'proxy_error']]);
  expect(rejected.every(r => r.fields.bridgeId === 'alpha')).toBe(true);
  expect(JSON.stringify(f.reports)).not.toContain('owner');
  const unknown = await fetch(f.url.replace('/alpha/', '/zeta/'), { method: 'POST', headers }); expect(unknown.status).toBe(404);
  expect(f.reports.at(-1)).toEqual({ event: 'route_rejected', fields: { status: 404, reason: 'bridge_unknown', bridgeId: 'zeta', method: 'POST' } });
});

test('generation replacement during credential verification cannot authorize the old route', async () => {
  const f = await fixture();
  const entered = Promise.withResolvers<void>(), verified = Promise.withResolvers<CredentialLease>();
  f.verification = async () => { entered.resolve(); return verified.promise; };
  const pending = fetch(f.url, { method: 'POST', headers });
  await entered.promise;
  f.binding = { ...f.binding!, binding: { ...f.binding!.binding, generation: 2 } };
  verified.resolve(f.owner);
  expect((await pending).status).toBe(401);
  expect(f.state.mutations).toBe(0);
  f.verification = undefined;
  expect((await fetch(f.url, { method: 'POST', headers })).status).toBe(204);
  expect(f.state.mutations).toBe(1);
});

test('unpublish invalidates an active stream and denies subsequent requests', async () => {
  const f = await fixture();
  f.state.stream = true;
  const response = await fetch(f.url, { headers });
  const reader = response.body!.getReader();
  await reader.read();
  f.registration = { ...f.registration!, desiredState: 'unpublished', revision: 2 };
  f.bindingRevoked.abort();
  await f.streamCancelled.promise;
  expect((await reader.read()).done).toBe(true);
  expect((await fetch(f.url, { headers })).status).toBe(410);
});

test('credential verifier failure is unavailable, never an anonymous fallback', async () => {
  const f = await fixture();
  f.verification = async () => { throw new Error('issuer unavailable'); };
  expect((await fetch(f.url, { method: 'POST', headers })).status).toBe(503);
  expect(f.state.contacts).toBe(0);
});

test('promoting a successor keeps a predecessor stream open until it ends while new requests route to the successor', async () => {
  const f = await fixture();
  const successor = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch(request) {
    if (request.headers.get('authorization') !== 'Bearer successor-private') return new Response(null, { status: 401 });
    return Response.json({ generation: 2 });
  } });
  cleanup.push(async () => { await successor.stop(true); });
  f.state.stream = true;
  const streaming = await fetch(f.url, { headers });
  expect(streaming.status).toBe(200);
  const reader = streaming.body!.getReader();
  expect(new TextDecoder().decode((await reader.read()).value)).toContain('data: private');
  // Promotion: routed lease switches while the old lease stays valid (not invalidated).
  f.binding = { binding: { bridgeId: 'alpha', connectorId: 'connector', bridgeRevision: 1, generation: 2, forwardPort: successor.port!, upstream: `http://127.0.0.1:${successor.port}/mcp` },
    invalidated: new AbortController().signal, upstreamAuthorization: 'Bearer successor-private' };
  f.state.stream = false;
  expect(await (await fetch(f.url, { headers })).json()).toEqual({ generation: 2 });
  const next = Promise.race([reader.read().then(r => r.done ? 'ended' : 'data'), new Promise(resolve => setTimeout(() => resolve('still-open'), 500))]);
  expect(await next).toBe('still-open');
  f.bindingRevoked.abort(); // predecessor withdrawn afterwards
  await f.streamCancelled;
});

test('the gateway replaces any caller-supplied principal header with the authorized principal', async () => {
  const f = await fixture();
  const seen: Array<string | null> = [];
  const echo = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch(request) { seen.push(request.headers.get('x-axbridge-principal')); return Response.json({}); } });
  cleanup.push(async () => { await echo.stop(true); });
  f.binding = { ...f.binding!, binding: { ...f.binding!.binding, generation: 3, forwardPort: echo.port!, upstream: `http://127.0.0.1:${echo.port}/mcp` }, upstreamAuthorization: undefined };
  expect((await fetch(f.url, { headers: { ...headers, 'x-axbridge-principal': 'forged' } })).status).toBe(200);
  expect(seen).toEqual(['owner']);
});

test('the unified address alpha.gateway.test/mcp serves the same bridge with its own origin checks and resource metadata', async () => {
  const f = await fixture();
  const appHeaders = { host: 'alpha.gateway.test', authorization: 'Bearer owner' };
  const unified = f.url.replace('/b/alpha/mcp', '/mcp');
  const ok = await fetch(unified, { method: 'POST', headers: appHeaders });
  expect(ok.status).toBe(204); expect(f.state.mutations).toBe(1);
  const anonymous = await fetch(unified, { method: 'POST', headers: { host: 'alpha.gateway.test' } });
  expect(anonymous.status).toBe(401);
  expect(anonymous.headers.get('www-authenticate')).toBe('Bearer resource_metadata="https://alpha.gateway.test/.well-known/oauth-protected-resource/mcp", scope="bridge:access"');
  // A browser Origin from the public origin is foreign to the app address; same-origin app requests pass.
  const foreign = await fetch(unified, { method: 'POST', headers: { ...appHeaders, origin: 'https://gateway.test' } }); expect(foreign.status).toBe(403);
  const same = await fetch(unified, { method: 'POST', headers: { ...appHeaders, origin: 'https://alpha.gateway.test' } }); expect(same.status).toBe(204);
  // The public-origin form keeps working beside it, and app hosts only expose /mcp.
  expect((await fetch(f.url, { method: 'POST', headers })).status).toBe(204);
  expect((await fetch(f.url, { method: 'POST', headers: { ...headers, host: 'alpha.gateway.test' } })).status).toBe(404);
  expect((await fetch(unified, { method: 'POST', headers: { ...appHeaders, host: 'zeta.gateway.test' } })).status).toBe(404);
  expect((await fetch(unified, { method: 'POST', headers: { ...appHeaders, host: 'www.gateway.test' } })).status).toBe(404);
});

test('an authorized unified-address request carries a per-request app-view grant for its principal; the public-origin form and callers cannot supply one', async () => {
  const f = await fixture();
  const minted: Array<{ principalId: string; bridgeId: string; appHost: string }> = [];
  f.appViews = { grant: input => { minted.push(input); return 'grant-' + minted.length + '-0123456789abcdef'; } };
  const unified = f.url.replace('/b/alpha/mcp', '/mcp');
  expect((await fetch(unified, { method: 'POST', headers: { host: 'alpha.gateway.test', authorization: 'Bearer owner', 'x-axbridge-app-view': 'evil.test forged-0123456789abcdef' } })).status).toBe(204);
  expect(f.state.lastAppView).toBe('alpha.gateway.test grant-1-0123456789abcdef');
  expect(minted).toEqual([{ principalId: 'owner', bridgeId: 'alpha', appHost: 'alpha.gateway.test' }]);
  expect((await fetch(f.url, { method: 'POST', headers })).status).toBe(204);
  expect(f.state.lastAppView).toBeUndefined();
});
