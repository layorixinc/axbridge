import { expect, test } from 'bun:test';
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from 'node:http';
import { createAppGateway } from '../src/gateway/app';
import { createAppSessions } from '../src/gateway/app-sessions';
import { createAppRelay } from '../src/connector/app-relay';
import { appHostFor, bridgeIdFromAppHost } from '../src/bridge/model';
import type { BridgeRegistration } from '../src/bridge/model';
import type { BindingLease } from '../src/bridge/ports';

const PUBLIC = 'https://agxbridge.test', SUFFIX = 'agxbridge.test';

test('app hostnames derive from bridge ids and reserved or malformed names never map to a bridge', () => {
  expect(appHostFor('canvas', SUFFIX)).toBe('canvas.agxbridge.test');
  expect(bridgeIdFromAppHost('canvas.agxbridge.test', SUFFIX)).toBe('canvas');
  for (const host of ['www.agxbridge.test', 'connect.agxbridge.test', 'auth.agxbridge.test', 'agxbridge.test', 'a.b.agxbridge.test', 'canvas.agxbridge.test:443x', 'Canvas.agxbridge.test', 'canvas.other.test'])
    expect(bridgeIdFromAppHost(host, SUFFIX)).toBeNull();
  expect(bridgeIdFromAppHost('canvas.agxbridge.test:443', SUFFIX)).toBe('canvas');
});

/** A disposable "app" (stands in for axcanvas) plus the connector-side relay in front of it, as frps would reach it. */
async function fixture() {
  const seen: Array<{ url: string; host: string; cookie: string | undefined; principal: string | undefined; auth: string | undefined; route: string | undefined }> = [];
  const app = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(request) {
    const url = new URL(request.url);
    seen.push({ url: url.pathname + url.search, host: request.headers.get('host') ?? '', cookie: request.headers.get('cookie') ?? undefined,
      principal: request.headers.get('x-axbridge-principal') ?? undefined, auth: request.headers.get('authorization') ?? undefined, route: request.headers.get('x-axbridge-route') ?? undefined });
    if (url.pathname === '/api/events') {
      return new Response(new ReadableStream({ async start(controller) { for (let i = 0; i < 3; i++) { controller.enqueue(new TextEncoder().encode(`data: ${i}\n\n`)); await Bun.sleep(30); } controller.close(); } }), { headers: { 'content-type': 'text/event-stream' } });
    }
    if (url.pathname === '/redirect') return new Response(null, { status: 302, headers: { location: '/#after' } });
    return new Response(`app ${url.pathname}${url.search} host=${request.headers.get('host')}`, { headers: { 'set-cookie': 'appcookie=1; Path=/', 'content-type': 'text/plain' } });
  } });
  const relay = createAppRelay({ origin: `http://127.0.0.1:${app.port}` });
  const relaySecret = 'Bearer ' + 'r'.repeat(40);
  const relayServer = createServer((request, response) => {
    if (request.headers.authorization !== relaySecret) { response.writeHead(403).end(); return; }
    void relay.handle(request, response);
  });
  await new Promise<void>(resolve => relayServer.listen(0, '127.0.0.1', resolve));
  const relayPort = (relayServer.address() as { port: number }).port;
  const registrations = new Map<string, BridgeRegistration>([['canvas', { id: 'canvas', ownerId: 'owner', connectorId: 'c1', desiredState: 'published', revision: 1 }],
    ['other', { id: 'other', ownerId: 'owner', connectorId: 'c2', desiredState: 'published', revision: 1 }],
    ['dark', { id: 'dark', ownerId: 'owner', connectorId: 'c3', desiredState: 'unpublished', revision: 2 }]]);
  const invalidated = new AbortController();
  const lease: BindingLease = { binding: { bridgeId: 'canvas', connectorId: 'c1', bridgeRevision: 1, generation: 1, forwardPort: relayPort, upstream: `http://127.0.0.1:${relayPort}/mcp` }, invalidated: invalidated.signal, upstreamAuthorization: relaySecret };
  const sessions = createAppSessions({ grantTtlMs: 60_000, sessionTtlMs: 3_600_000 });
  const reports: Array<Record<string, unknown>> = [];
  const mcpSeen: Array<{ host: string; url: string; cookie: string | undefined }> = [];
  const gateway = createAppGateway({ publicOrigin: PUBLIC, appHostSuffix: SUFFIX, sessions,
    mcp: { resource: PUBLIC + '/mcp', authorizationServer: PUBLIC + '/auth', scopes: ['bridge:access'],
      authorizationMetadata: async () => Response.json({ issuer: PUBLIC + '/auth', authorization_endpoint: PUBLIC + '/auth/oauth2/authorize' }),
      async handle(request, response) {
      mcpSeen.push({ host: request.headers.host ?? '', url: request.url ?? '', cookie: request.headers.cookie });
      response.writeHead(401, { 'www-authenticate': 'Bearer resource_metadata="https://canvas.agxbridge.test/.well-known/oauth-protected-resource/mcp", scope="bridge:access"' }).end();
    } },
    bridges: { get: (id: string) => registrations.get(id), isTombstoned: () => false } as never,
    bindings: { get: (id: string) => id === 'canvas' ? lease : null } as never,
    members: { isMember: (bridgeId, principal) => bridgeId === 'other' && principal === 'member-b' },
    limits: { maxConcurrent: 8, maxBodyBytes: 65536, maxDurationMs: 30_000 },
    report: (event, fields) => reports.push({ event, ...fields }) });
  const front = createServer((request: IncomingMessage, response: ServerResponse) => { void gateway.handle(request, response); });
  await new Promise<void>(resolve => front.listen(0, '127.0.0.1', resolve));
  const port = (front.address() as { port: number }).port;
  const call = (host: string, path: string, headers: Record<string, string> = {}, method = 'GET') => new Promise<{ status: number; headers: IncomingMessage['headers']; body: string }>((resolve, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port, path, method, headers: { host, ...headers } }, res => { let body = ''; res.on('data', c => body += c); res.on('end', () => resolve({ status: res.statusCode!, headers: res.headers, body })); });
    req.on('error', reject); req.end();
  });
  return { call, seen, mcpSeen, sessions, registrations, invalidated, reports, async close() { gateway.close(); front.close(); relayServer.close(); await app.stop(true); } };
}

test('an app request without a session redirects to the public origin login for exactly that app host and path', async () => {
  const f = await fixture();
  try {
    const r = await f.call('canvas.agxbridge.test', '/?x=1#frag'.split('#')[0]!);
    expect(r.status).toBe(302);
    expect(r.headers.location).toBe(`${PUBLIC}/auth/app?host=canvas.agxbridge.test&next=${encodeURIComponent('/?x=1')}`);
    expect(f.seen).toHaveLength(0);
    const post = await f.call('canvas.agxbridge.test', '/api/x', {}, 'POST');
    expect(post.status).toBe(401);
    for (const host of ['www.agxbridge.test', 'nope.agxbridge.test', 'agxbridge.test']) expect((await f.call(host, '/')).status).toBe(404);
  } finally { await f.close(); }
});

test('a one-time grant becomes an app-host cookie; the relay restores the public Host, strips the axbridge cookie and forwards the principal, SSE and query', async () => {
  const f = await fixture();
  try {
    const grant = f.sessions.grant({ principalId: 'owner', bridgeId: 'canvas', appHost: 'canvas.agxbridge.test' });
    const redeemed = await f.call('canvas.agxbridge.test', `/_axbridge/session?grant=${grant}&next=${encodeURIComponent('/?x=1')}`);
    expect(redeemed.status).toBe(302); expect(redeemed.headers.location).toBe('/?x=1');
    const cookie = String(redeemed.headers['set-cookie']![0]);
    expect(cookie).toMatch(/^__Host-axbridge_app=[A-Za-z0-9_-]+; Path=\/; Secure; HttpOnly; SameSite=Lax/);
    expect((await f.call('canvas.agxbridge.test', `/_axbridge/session?grant=${grant}&next=/`)).status).toBe(403); // single use
    const token = cookie.split(';')[0]!;
    const page = await f.call('canvas.agxbridge.test', '/?x=1', { cookie: `${token}; appcookie=1` });
    expect(page.status).toBe(200); expect(page.body).toBe('app /?x=1 host=canvas.agxbridge.test');
    expect(page.headers['set-cookie']).toEqual(['appcookie=1; Path=/']);
    expect(f.seen[0]).toMatchObject({ host: 'canvas.agxbridge.test', cookie: 'appcookie=1', principal: 'owner', auth: undefined, route: undefined });
    const events = await f.call('canvas.agxbridge.test', '/api/events', { cookie: token });
    expect(events.headers['content-type']).toBe('text/event-stream'); expect(events.body).toBe('data: 0\n\ndata: 1\n\ndata: 2\n\n');
    const redirect = await f.call('canvas.agxbridge.test', '/redirect', { cookie: token });
    expect(redirect.status).toBe(302); expect(redirect.headers.location).toBe('/#after');
    // The cookie is bound to one app host: it never opens another bridge, and a non-member is refused there even with a grant for its own bridge.
    expect((await f.call('other.agxbridge.test', '/', { cookie: token })).status).toBe(302);
    const member = f.sessions.grant({ principalId: 'member-b', bridgeId: 'other', appHost: 'other.agxbridge.test' });
    const memberCookie = String((await f.call('other.agxbridge.test', `/_axbridge/session?grant=${member}&next=/`)).headers['set-cookie']![0]).split(';')[0]!;
    expect((await f.call('other.agxbridge.test', '/', { cookie: memberCookie })).status).toBe(503); // member admitted, no connector bound
    expect(f.sessions.grant({ principalId: 'member-b', bridgeId: 'canvas', appHost: 'canvas.agxbridge.test' })).toBeDefined();
    const stranger = f.sessions.grant({ principalId: 'member-b', bridgeId: 'canvas', appHost: 'canvas.agxbridge.test' });
    const strangerCookie = String((await f.call('canvas.agxbridge.test', `/_axbridge/session?grant=${stranger}&next=/`)).headers['set-cookie']![0]).split(';')[0]!;
    expect((await f.call('canvas.agxbridge.test', '/', { cookie: strangerCookie })).status).toBe(403);
    expect((await f.call('dark.agxbridge.test', '/', { cookie: token })).status).toBe(302);
    f.registrations.set('canvas', { ...f.registrations.get('canvas')!, desiredState: 'unpublished' });
    expect((await f.call('canvas.agxbridge.test', '/', { cookie: token })).status).toBe(404);
    f.registrations.set('canvas', { ...f.registrations.get('canvas')!, desiredState: 'published' });
    f.sessions.revokePrincipal('owner');
    expect((await f.call('canvas.agxbridge.test', '/', { cookie: token })).status).toBe(302);
  } finally { await f.close(); }
}, 20_000);

test('grants expire, bind to their app host, and next must be a local path', async () => {
  const sessions = createAppSessions({ grantTtlMs: 10, sessionTtlMs: 1000 });
  const grant = sessions.grant({ principalId: 'p', bridgeId: 'canvas', appHost: 'canvas.agxbridge.test' });
  expect(sessions.redeem(grant, 'other.agxbridge.test')).toBeNull();
  await Bun.sleep(20);
  expect(sessions.redeem(grant, 'canvas.agxbridge.test')).toBeNull();
  const f = await fixture();
  try {
    const g = f.sessions.grant({ principalId: 'owner', bridgeId: 'canvas', appHost: 'canvas.agxbridge.test' });
    for (const next of ['//evil.test/x', 'https://evil.test', 'relative']) {
      const r = await f.call('canvas.agxbridge.test', `/_axbridge/session?grant=${g}&next=${encodeURIComponent(next)}`);
      expect(r.status).toBe(400);
    }
  } finally { await f.close(); }
});

test('the unified address <bridge>.<zone>/mcp is a bearer route that never consults app cookies and advertises the host resource metadata', async () => {
  const f = await fixture();
  try {
    const grant = f.sessions.grant({ principalId: 'owner', bridgeId: 'canvas', appHost: 'canvas.agxbridge.test' });
    const token = String((await f.call('canvas.agxbridge.test', `/_axbridge/session?grant=${grant}&next=/`)).headers['set-cookie']![0]).split(';')[0]!;
    // A browser session cookie grants nothing on /mcp: the request reaches the MCP handler without the cookie and is answered by it.
    const viaCookie = await f.call('canvas.agxbridge.test', '/mcp', { cookie: token }, 'POST');
    expect(viaCookie.status).toBe(401); expect(viaCookie.headers['www-authenticate']).toBe('Bearer resource_metadata="https://canvas.agxbridge.test/.well-known/oauth-protected-resource/mcp", scope="bridge:access"');
    expect(f.mcpSeen).toEqual([{ host: 'canvas.agxbridge.test', url: '/mcp', cookie: undefined }]);
    const metadata = await f.call('canvas.agxbridge.test', '/.well-known/oauth-protected-resource/mcp');
    expect(metadata.status).toBe(200);
    expect(JSON.parse(metadata.body)).toEqual({ resource: PUBLIC + '/mcp', authorization_servers: [PUBLIC + '/auth'], scopes_supported: ['bridge:access'], bearer_methods_supported: ['header'] });
    expect((await f.call('dark.agxbridge.test', '/.well-known/oauth-protected-resource/mcp')).status).toBe(404);
    expect((await f.call('nope.agxbridge.test', '/mcp', {}, 'POST')).status).toBe(404);
  } finally { await f.close(); }
});

test('an app host answers root OAuth discovery for agents as JSON, never as a login redirect', async () => {
  const f = await fixture();
  try {
    const prm = await f.call('canvas.agxbridge.test', '/.well-known/oauth-protected-resource');
    expect(prm.status).toBe(200);
    expect(JSON.parse(prm.body)).toEqual({ resource: PUBLIC + '/mcp', authorization_servers: [PUBLIC + '/auth'], scopes_supported: ['bridge:access'], bearer_methods_supported: ['header'] });
    for (const path of ['/.well-known/oauth-authorization-server', '/.well-known/openid-configuration']) {
      const as = await f.call('canvas.agxbridge.test', path);
      expect(as.status).toBe(200);
      expect(JSON.parse(as.body).issuer).toBe(PUBLIC + '/auth');
    }
    expect((await f.call('canvas.agxbridge.test', '/.well-known/oauth-authorization-server', {}, 'POST')).status).toBe(405);
    expect((await f.call('dark.agxbridge.test', '/.well-known/oauth-protected-resource')).status).toBe(404);
  } finally { await f.close(); }
});

test('a partitioned redemption sets a SameSite=None; Partitioned cookie for the chat iframe and still binds to the app host', async () => {
  const f = await fixture();
  try {
    const grant = f.sessions.grant({ principalId: 'owner', bridgeId: 'canvas', appHost: 'canvas.agxbridge.test' });
    const redeemed = await f.call('canvas.agxbridge.test', `/_axbridge/session?grant=${grant}&partitioned=1&next=%2F%23s`);
    expect(redeemed.status).toBe(302); expect(redeemed.headers.location).toBe('/#s');
    const cookie = String(redeemed.headers['set-cookie']![0]);
    expect(cookie).toMatch(/^__Host-axbridge_app=[A-Za-z0-9_-]+; Path=\/; Secure; HttpOnly; SameSite=None; Partitioned; Max-Age=43200$/);
    const page = await f.call('canvas.agxbridge.test', '/', { cookie: cookie.split(';')[0]! });
    expect(page.status).toBe(200);
  } finally { await f.close(); }
});

test('a chat re-rendering its view replays a spent grant: a live app session continues to the app, otherwise a readable expiry page, never a blank 403', async () => {
  const f = await fixture();
  try {
    const grant = f.sessions.grant({ principalId: 'owner', bridgeId: 'canvas', appHost: 'canvas.agxbridge.test' });
    const path = `/_axbridge/session?grant=${grant}&partitioned=1&next=%2F%23s`;
    const cookie = String((await f.call('canvas.agxbridge.test', path)).headers['set-cookie']![0]).split(';')[0]!;
    // Same frame partition, same spent grant: the existing session for this app host and bridge is reused; no new cookie is minted.
    const reload = await f.call('canvas.agxbridge.test', path, { cookie });
    expect(reload.status).toBe(302); expect(reload.headers.location).toBe('/#s'); expect(reload.headers['set-cookie']).toBeUndefined();
    // No session (or another app host's / bridge's session): explained in the frame, still refused.
    for (const headers of [{}, { cookie: '__Host-axbridge_app=forged' }] as Array<Record<string, string>>) {
      const expired = await f.call('canvas.agxbridge.test', path, headers);
      expect(expired.status).toBe(403);
      expect(expired.headers['content-type']).toMatch(/^text\/html/);
      expect(expired.body).toContain('Ask the assistant to open the view again');
      expect(expired.headers['content-security-policy']).toContain("default-src 'none'");
    }
    const other = f.sessions.grant({ principalId: 'member-b', bridgeId: 'other', appHost: 'other.agxbridge.test' });
    const otherCookie = String((await f.call('other.agxbridge.test', `/_axbridge/session?grant=${other}&next=%2F`)).headers['set-cookie']![0]).split(';')[0]!;
    expect((await f.call('canvas.agxbridge.test', path, { cookie: otherCookie })).status).toBe(403);
    // A spent grant never redirects off the app host.
    expect((await f.call('canvas.agxbridge.test', `/_axbridge/session?grant=${grant}&next=https%3A%2F%2Fevil.test`, { cookie })).status).toBe(400);
  } finally { await f.close(); }
});
