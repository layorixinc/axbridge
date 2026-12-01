import { isPublicOrigin } from '../config/endpoints';
import { PublicationError } from '../bridge/publications';
import type { PublicationService } from '../bridge/service';

/** Bearer-only owner API. Browser authentication/CSRF and public ingress are separate gates. */
export function createPublicationServer(options: {
  service: PublicationService; publicOrigin: string; port?: number; allowLoopbackHttp?: boolean;
}) {
  if (!isPublicOrigin(options.publicOrigin) || (new URL(options.publicOrigin).protocol !== 'https:' && !options.allowLoopbackHttp)) throw new TypeError('Management origin requires HTTPS');
  const configured = new URL(options.publicOrigin);
  let expectedHost = configured.host, active = 0, closed = false;
  const json = (body: unknown, status = 200) => Response.json(body, { status, headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
  const server = Bun.serve({ hostname: '127.0.0.1', port: options.port ?? 0, maxRequestBodySize: 4096, idleTimeout: 10,
    async fetch(request) {
      if (closed) return json({ code: 'publication_closed' }, 503);
      if (request.headers.get('host') !== expectedHost || request.headers.has('origin') || request.headers.has('cookie')) return json({ code: 'management_origin_forbidden' }, 403);
      if (active >= 8) return json({ code: 'publication_busy' }, 429);
      active++;
      let timer: Timer | undefined;
      try {
        const url = new URL(request.url), authorization = request.headers.get('authorization') ?? '';
        if (url.search || url.hash) throw new PublicationError(400, 'query_not_supported');
        if (request.method === 'POST') {
          if (request.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !== 'application/json') throw new PublicationError(415, 'json_required');
          const body = await Promise.race([request.json(), new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new PublicationError(408, 'body_deadline')), 10_000); })]);
          clearTimeout(timer);
          if (request.signal.aborted || closed) throw new PublicationError(503, 'publication_closed');
          if (url.pathname === '/bridges') {
            const result = await options.service.createBridge(authorization, body);
            return json(result, 201);
          }
          const publication = /^\/bridges\/([a-z0-9-]{1,63})\/publication$/.exec(url.pathname);
          if (publication) {
            if (!body || typeof body !== 'object' || !('bridgeId' in body) || body.bridgeId !== publication[1]) throw new PublicationError(400, 'bridge_path_mismatch');
            const result = await options.service.setPublication(authorization, body);
            return json(result, result.phase === 'accepted' ? 202 : 200);
          }
        } else if (request.method === 'GET') {
          const bridge = /^\/bridges\/([a-z0-9-]{1,63})$/.exec(url.pathname);
          if (bridge) return json(await options.service.getBridge(authorization, bridge[1]!));
          const operation = /^\/operations\/([a-f0-9-]{36})$/.exec(url.pathname);
          if (operation) return json(await options.service.getOperation(authorization, operation[1]!));
        }
        return json({ code: 'not_found' }, 404);
      } catch (error) {
        if (error instanceof PublicationError) return json({ code: error.code }, error.status);
        if (error instanceof SyntaxError) return json({ code: 'invalid_json' }, 400);
        return json({ code: 'publication_unavailable' }, 503);
      } finally { clearTimeout(timer); active--; }
    },
  });
  const url = `http://127.0.0.1:${server.port}`;
  if (options.allowLoopbackHttp && configured.protocol === 'http:' && !configured.port) expectedHost = new URL(url).host;
  return { url, async close() { if (!closed) { closed = true; await server.stop(true); } } };
}
