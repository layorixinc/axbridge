// Isolated protocol diagnosis: no public origins, credentials, writes or automatic replay.
import { createServer } from 'node:http';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { z } from 'zod/v4';
import { createBridgeProxy } from '../src/transport/bridge-proxy';

for (const mode of ['legacy', 'auto'] as const) {
  for (const route of ['direct', 'gateway'] as const) {
    const revoked = new AbortController(), release = new AbortController();
    const progress = Promise.withResolvers<void>();
    let calls = 0, wireEndedAt: number | undefined, status: number | undefined;
    let cancelDirect: (() => void) | undefined;
    const started = performance.now();
    const handler = createMcpHandler(() => {
      const server = new McpServer({ name: 'interruption-diagnosis', version: '1.0.0' });
      server.registerTool('work', { description: 'Read-only isolated interruption diagnosis.', inputSchema: z.object({}), annotations: { readOnlyHint: true } }, async (_, ctx) => {
        calls++;
        const token = ctx.mcpReq._meta?.progressToken;
        if (token === undefined) throw new Error('Progress token required for diagnosis');
        await ctx.mcpReq.notify({ method: 'notifications/progress', params: { progressToken: token, progress: 1, total: 2 } });
        await new Promise<void>(resolve => {
          if (release.signal.aborted) resolve();
          else release.signal.addEventListener('abort', () => resolve(), { once: true });
        });
        return { content: [{ type: 'text', text: 'Released during cleanup; not a completed client result.' }] };
      });
      return server;
    });
    const upstream = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(request) {
      const response = await handler.fetch(request);
      if (route !== 'direct' || !response.headers.get('content-type')?.includes('text/event-stream') || request.method !== 'POST') return response;
      const reader = response.body!.getReader();
      let ended = false;
      const body = new ReadableStream<Uint8Array>({
        start(controller) { cancelDirect = () => { if (ended) return; ended = true; controller.close(); void reader.cancel().catch(() => {}); }; },
        async pull(controller) { const next = await reader.read(); if (ended) return; if (next.done) { ended = true; controller.close(); } else controller.enqueue(next.value); },
        cancel() { ended = true; return reader.cancel(); },
      });
      return new Response(body, { status: response.status, headers: response.headers });
    } });
    const front = createServer((req, res) => { void bridge.handle(req, res); });
    await new Promise<void>(resolve => front.listen(0, '127.0.0.1', resolve));
    const address = front.address();
    if (!address || typeof address === 'string') throw new Error('Missing diagnostic listener');
    const origin = `http://127.0.0.1:${address.port}`;
    const bridge = createBridgeProxy({ publicOrigin: origin, publicPath: '/mcp', upstream: `http://127.0.0.1:${upstream.port}/mcp`,
      authorize: () => ({ credentialId: 'isolated', expiresAt: Date.now() + 10000, revoked: revoked.signal }),
      maxBodyBytes: 4096, maxConcurrent: 4, maxDurationMs: 5000 });
    const errors: string[] = [];
    const client = new Client({ name: 'interruption-diagnosis', version: '1.0.0' }, { versionNegotiation: { mode } });
    client.onerror = error => errors.push(error.name);
    const transport = new StreamableHTTPClientTransport(new URL(route === 'direct' ? `http://127.0.0.1:${upstream.port}/mcp` : origin + '/mcp'), {
      fetch: async (input, init) => {
        const response = await fetch(input, init);
        if (!response.body || !response.headers.get('content-type')?.includes('text/event-stream') || init?.method !== 'POST') return response;
        status = response.status;
        const reader = response.body.getReader();
        return new Response(new ReadableStream<Uint8Array>({
          async pull(controller) { try { const next = await reader.read(); if (next.done) { wireEndedAt = performance.now(); controller.close(); } else controller.enqueue(next.value); } catch (error) { wireEndedAt = performance.now(); controller.error(error); } },
          cancel() { return reader.cancel(); },
        }), { status: response.status, headers: response.headers });
      },
    });
    try {
      await client.connect(transport, { timeout: 3000 });
      let settled = false;
      const outcome = client.callTool({ name: 'work', arguments: {} }, { timeout: 1200, onprogress: () => progress.resolve() })
        .then(() => { settled = true; return 'unexpected-result'; }, error => { settled = true; return error.name + ': ' + error.message; });
      await Promise.race([progress.promise, outcome.then(value => { throw new Error('Call ended before progress: ' + value); })]);
      const interruptedAt = performance.now();
      if (route === 'gateway') revoked.abort(); else cancelDirect!();
      await Bun.sleep(150);
      const pendingAfterEof = !settled;
      const result = await outcome;
      if (wireEndedAt === undefined || wireEndedAt - interruptedAt > 1000 || calls !== 1 || bridge.activeRequests !== 0 || result === 'unexpected-result') throw new Error('Interruption invariant failed');
      console.log(JSON.stringify({ mode, protocolVersion: client.getNegotiatedProtocolVersion(), route, httpStatus: status, wireEndMs: Math.round(wireEndedAt - interruptedAt), pendingAfter150Ms: pendingAfterEof,
        settledMs: Math.round(performance.now() - interruptedAt), result, calls, activeRequests: bridge.activeRequests, errors, elapsedMs: Math.round(performance.now() - started) }));
    } finally {
      release.abort(); await client.close(); bridge.unpublish(); front.closeAllConnections();
      await new Promise<void>(resolve => front.close(() => resolve())); await upstream.stop(true);
    }
  }
}
