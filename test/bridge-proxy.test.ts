import { afterEach, expect, test } from 'bun:test';
import { createServer, type Server } from 'node:http';
import type { Server as BunServer } from 'bun';
import { createBridgeProxy, type BridgeGrant, type BridgeProxy, type BridgeProxyOptions } from '../src/transport/bridge-proxy';

const cleanup: Array<() => void | Promise<void>> = [];
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close(); });


async function gateway(upstream: string, overrides: Partial<BridgeProxyOptions> = {}) {
  const credential = new AbortController();
  let bridge: BridgeProxy | undefined;
  const server: Server = createServer((req, res) => {
    if (!bridge) { res.writeHead(503).end(); return; }
    void bridge.handle(req, res);
  });
  const listening = Promise.withResolvers<void>();
  server.once('error', listening.reject);
  server.listen(0, '127.0.0.1', listening.resolve);
  await listening.promise;
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('missing loopback address');
  const origin = `http://127.0.0.1:${address.port}`;
  const grant: BridgeGrant = { credentialId: 'fixture', revoked: credential.signal, expiresAt: Date.now() + 10_000 };
  bridge = createBridgeProxy({
    publicOrigin: origin, publicPath: '/b/test/mcp', upstream,
    authorize: req => req.headers.authorization === 'Bearer fixture' ? grant : null,
    maxBodyBytes: 4096, maxConcurrent: 8, maxDurationMs: 5000,
    ...overrides,
  });
  const registered = bridge;
  cleanup.push(async () => {
    registered.unpublish();
    server.closeAllConnections();
    const closed = Promise.withResolvers<void>();
    server.close(() => closed.resolve());
    await closed.promise;
  });
  return { bridge, credential, url: origin + '/b/test/mcp', origin };
}

function origin(fetch: (req: Request) => Response | Promise<Response>) {
  const server: BunServer<undefined> = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch });
  cleanup.push(() => server.stop(true));
  return `http://127.0.0.1:${server.port}/mcp`;
}

function streamingOrigin() {
  let cancelled = 0;
  const controllers = new Set<ReadableStreamDefaultController<Uint8Array>>();
  const waiters: Array<{ count: number; resolve(): void }> = [];
  const url = origin(() => {
    let source: ReadableStreamDefaultController<Uint8Array>;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        source = controller;
        controllers.add(controller);
        controller.enqueue(new TextEncoder().encode('data: first\n\n'));
      },
      cancel() {
        controllers.delete(source);
        cancelled++;
        for (let i = waiters.length - 1; i >= 0; i--) {
          if (cancelled >= waiters[i].count) waiters.splice(i, 1)[0].resolve();
        }
      },
    });
    return new Response(body, { headers: { 'content-type': 'text/event-stream' } });
  });
  return {
    url,
    whenCancelled(count: number) {
      if (cancelled >= count) return Promise.resolve();
      const ready = Promise.withResolvers<void>();
      waiters.push({ count, resolve: ready.resolve });
      return ready.promise;
    },
    push() { for (const controller of controllers) controller.enqueue(new TextEncoder().encode('data: next\n\n')); },
  };
}

const headers = { authorization: 'Bearer fixture' };

test('SSE body cancellation reaches upstream and releases the active request', async () => {
  const upstream = streamingOrigin();
  const g = await gateway(upstream.url);
  const response = await fetch(g.url, { headers });
  const reader = response.body!.getReader();
  expect(new TextDecoder().decode((await reader.read()).value)).toContain('data: first');
  expect(g.bridge.activeRequests).toBe(1);
  await reader.cancel();
  await upstream.whenCancelled(1);
  expect(g.bridge.activeRequests).toBe(0);
});

test('revocation closes existing streams and refuses a later request', async () => {
  const upstream = streamingOrigin();
  const g = await gateway(upstream.url);
  const response = await fetch(g.url, { headers });
  const reader = response.body!.getReader();
  await reader.read();
  g.credential.abort();
  await upstream.whenCancelled(1);
  expect(g.bridge.activeRequests).toBe(0);
  expect((await reader.read()).done).toBe(true);
  expect((await fetch(g.url, { headers })).status).toBe(401);
});

test('unpublish terminates active streams and blocks future access', async () => {
  const upstream = streamingOrigin();
  const g = await gateway(upstream.url);
  const response = await fetch(g.url, { headers });
  await response.body!.getReader().read();
  g.bridge.unpublish();
  await upstream.whenCancelled(1);
  expect(g.bridge.activeRequests).toBe(0);
  expect((await fetch(g.url, { headers })).status).toBe(410);
});

test('a credential revoked while authorization is pending cannot start an upstream request', async () => {
  let touched = 0;
  const url = origin(() => { touched++; return new Response('private'); });
  const allowed = Promise.withResolvers<BridgeGrant>();
  const entered = Promise.withResolvers<void>();
  const revocation = new AbortController();
  const g = await gateway(url, { authorize: () => { entered.resolve(); return allowed.promise; } });
  const pending = fetch(g.url, { headers });
  await entered.promise;
  revocation.abort();
  allowed.resolve({ credentialId: 'fixture', revoked: revocation.signal, expiresAt: Date.now() + 1000 });
  expect((await pending).status).toBe(401);
  expect(touched).toBe(0);
});

test('deadline and credential expiry terminate upstream streams', async () => {
  // Real clock integration: expiry must interrupt a live OS socket, not just execute a mocked callback.
  for (const kind of ['deadline', 'expiry']) {
    const upstream = streamingOrigin();
    const revoked = new AbortController();
    const g = await gateway(upstream.url, kind === 'deadline'
      ? { maxDurationMs: 300 }
      : { authorize: () => ({ credentialId: 'fixture', revoked: revoked.signal, expiresAt: Date.now() + 300 }) });
    const response = await fetch(g.url, { headers });
    const reader = response.body!.getReader();
    await reader.read();
    await upstream.whenCancelled(1);
    expect(g.bridge.activeRequests).toBe(0);
    // Already-sent HTTP headers cannot be replaced with an invented success/error result.
    expect((await reader.read()).done).toBe(true);
  }
});

test('known route, credentials, Origin and body policy fail before upstream access', async () => {
  let touched = 0;
  const upstream = origin(() => { touched++; return new Response('private'); });
  const g = await gateway(upstream, { maxBodyBytes: 4 });
  expect((await fetch(g.url)).status).toBe(401);
  expect((await fetch(g.url.replace('/b/test/', '/b/other/'), { headers })).status).toBe(404);
  expect((await fetch(g.url, { headers: { ...headers, origin: 'https://evil.invalid' } })).status).toBe(403);
  expect((await fetch(g.url, { method: 'POST', headers, body: 'too-large' })).status).toBe(413);
  expect(touched).toBe(0);
});

test('headers and a complete upload survive without treating normal request completion as cancellation', async () => {
  const upstream = origin(async req => Response.json({
    path: new URL(req.url).pathname, query: new URL(req.url).search,
    body: await req.text(), authorization: req.headers.get('authorization'),
    injectedIdentity: req.headers.get('x-user-id'), forwarded: req.headers.get('x-forwarded-for'),
    session: req.headers.get('mcp-session-id'),
  }, { headers: { 'mcp-session-id': 'upstream-session' } }));
  const g = await gateway(upstream, { upstreamAuthorization: 'Bearer upstream-only' });
  const response = await fetch(g.url + '?cursor=2', {
    method: 'POST', body: 'real-body',
    headers: { ...headers, 'x-user-id': 'forged', 'x-forwarded-for': 'forged', 'mcp-session-id': 'session' },
  });
  expect(await response.json()).toEqual({ path: '/mcp', query: '?cursor=2', body: 'real-body', authorization: 'Bearer upstream-only', injectedIdentity: null, forwarded: null, session: 'session' });
  expect(response.headers.get('mcp-session-id')).toBe('upstream-session');
  expect(g.bridge.activeRequests).toBe(0);
});

test('an upload buffered during asynchronous authorization is not consumed before proxy piping', async () => {
  const body = 'synthetic-buffered-upload-'.repeat(40);
  const upstream = origin(async request => new Response(await request.text()));
  const revoked = new AbortController();
  const g = await gateway(upstream, { authorize: async request => {
    const deadline = Date.now() + 1000;
    request.read(0);
    while (request.readableLength < body.length && Date.now() < deadline) await Bun.sleep(1);
    if (request.readableLength !== body.length) throw new Error('Fixture upload was not buffered');
    return { credentialId: 'buffered-owner', revoked: revoked.signal, expiresAt: Date.now() + 10_000 };
  } });
  const response = await fetch(g.url, { method: 'POST', headers, body, signal: AbortSignal.timeout(2000) });
  expect(response.status).toBe(200);
  expect(await response.text()).toBe(body);
});

test('one cancelled stream does not terminate a different authorized request', async () => {
  const upstream = streamingOrigin();
  const g = await gateway(upstream.url);
  const first = await fetch(g.url, { headers });
  const second = await fetch(g.url, { headers });
  const a = first.body!.getReader(), b = second.body!.getReader();
  await a.read(); await b.read();
  await a.cancel();
  await upstream.whenCancelled(1);
  upstream.push();
  expect((await b.read()).done).toBe(false);
  expect(g.bridge.activeRequests).toBe(1);
  await b.cancel();
  await upstream.whenCancelled(2);
  expect(g.bridge.activeRequests).toBe(0);
});

test('concurrency admission stays bounded while an SSE stream is active', async () => {
  const upstream = streamingOrigin();
  const g = await gateway(upstream.url, { maxConcurrent: 1 });
  const first = await fetch(g.url, { headers });
  expect((await fetch(g.url, { headers })).status).toBe(429);
  await first.body!.cancel();
  await upstream.whenCancelled(1);
});

test('explicit cancellation stays available at capacity and only targets the authorizing credential', async () => {
  const upstream = streamingOrigin();
  const owner = new AbortController(), other = new AbortController();
  const g = await gateway(upstream.url, {
    maxConcurrent: 1,
    authorize: req => {
      const id = req.headers.authorization === 'Bearer fixture' ? 'owner' : req.headers.authorization === 'Bearer other' ? 'other' : null;
      return id ? { credentialId: id, revoked: (id === 'owner' ? owner : other).signal, expiresAt: Date.now() + 10_000 } : null;
    },
  });
  const first = await fetch(g.url, { headers });
  const requestId = first.headers.get('x-axbridge-request-id')!;
  const reader = first.body!.getReader();
  await reader.read();
  const cancelHeaders = { 'x-axbridge-request-id': requestId, authorization: 'Bearer other' };
  expect((await fetch(g.url + '/cancel', { method: 'POST', headers: cancelHeaders })).status).toBe(404);
  upstream.push();
  expect((await reader.read()).done).toBe(false);
  expect((await fetch(g.url + '/cancel', {
    method: 'POST', headers: { ...cancelHeaders, authorization: 'Bearer fixture' },
  })).status).toBe(202);
  await upstream.whenCancelled(1);
  expect((await reader.read()).done).toBe(true);
  expect(g.bridge.activeRequests).toBe(0);
});

test('an active request ID cannot be reused under the same credential', async () => {
  const upstream = streamingOrigin();
  const g = await gateway(upstream.url);
  const requestId = crypto.randomUUID();
  const requestHeaders = { ...headers, 'x-axbridge-request-id': requestId };
  const first = await fetch(g.url, { headers: requestHeaders });
  expect((await fetch(g.url, { headers: requestHeaders })).status).toBe(409);
  await first.body!.cancel();
  await upstream.whenCancelled(1);
});
