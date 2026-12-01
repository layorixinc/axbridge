import * as z from 'zod/v4';
import { isPublicOrigin } from '../config/endpoints';
import { EnrollmentError } from './enrollment-records';
import type { EnrollmentService } from './enrollment-service';

const version = z.object({ version: z.literal(1) }).strict();
const issue = version.extend({ requestId: z.uuid(), bridgeId: z.string(), ttlSeconds: z.number().int().min(1).max(600) }).strict();
export function createEnrollmentServer(options: {
  service: EnrollmentService; publicOrigin: string; hostname?: '127.0.0.1' | '::1'; port?: number; allowLoopbackHttp?: boolean;
}) {
  if (!isPublicOrigin(options.publicOrigin) || (new URL(options.publicOrigin).protocol !== 'https:' && !options.allowLoopbackHttp)) throw new TypeError('Enrollment origin requires HTTPS');
  if (!['127.0.0.1', '::1'].includes(options.hostname ?? '127.0.0.1')) throw new TypeError('Enrollment listener must remain loopback-only');
  const configured = new URL(options.publicOrigin); let expectedHost = configured.host, active = 0, closed = false;
  const json = (body: unknown, status = 200) => Response.json(body, { status, headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
  const server = Bun.serve({ hostname: options.hostname ?? '127.0.0.1', port: options.port ?? 0, maxRequestBodySize: 65536, idleTimeout: 10,
    async fetch(request) {
      if (closed) return json({ code: 'enrollment_closed' }, 503);
      if (request.headers.get('host') !== expectedHost || request.headers.has('origin') || request.headers.has('cookie')) return json({ code: 'enrollment_origin_forbidden' }, 403);
      if (active >= 8) return json({ code: 'enrollment_busy' }, 429);
      active++;
      try {
        const url = new URL(request.url), authorization = request.headers.get('authorization') ?? '';
        if (url.search || url.hash) throw new EnrollmentError(400, 'query_credentials_not_supported');
        if (request.method === 'POST') {
          if (!request.headers.get('content-type')?.toLowerCase().startsWith('application/json')) throw new EnrollmentError(415, 'json_required');
          const body: unknown = await request.json();
          if (url.pathname === '/enrollments') {
            const parsed = issue.parse(body);
            return json(await options.service.invite(authorization, { requestId: parsed.requestId, bridgeId: parsed.bridgeId, ttlSeconds: parsed.ttlSeconds }), 201);
          }
          version.parse(body);
          if (url.pathname === '/enrollments/redeem') {
            const match = /^Enrollment ([A-Za-z0-9_-]+)$/.exec(authorization);
            if (!match) throw new EnrollmentError(401, 'enrollment_token_required');
            return json(await options.service.redeem(match[1]!));
          }
          if (url.pathname === '/connectors/renew') return json(await options.service.renew(authorization));
          if (url.pathname === '/connectors/abandon') return json(await options.service.abandon(authorization));
          const revoke = /^\/enrollments\/([a-f0-9-]+)\/revoke$/.exec(url.pathname);
          if (revoke) return json(await options.service.revoke(authorization, z.uuid().parse(revoke[1])));
        } else if (request.method === 'GET') {
          const operation = /^\/enrollments\/([a-f0-9-]+)$/.exec(url.pathname);
          if (operation) return json(await options.service.status(authorization, z.uuid().parse(operation[1])));
        }
        return json({ code: 'not_found' }, 404);
      } catch (error) {
        if (error instanceof EnrollmentError) return json({ code: error.code, operationId: error.operationId }, error.status);
        if (error instanceof z.ZodError || error instanceof SyntaxError) return json({ code: 'invalid_enrollment_request' }, 400);
        return json({ code: 'enrollment_unavailable' }, 503);
      } finally { active--; }
    },
  });
  const url = `http://${options.hostname === '::1' ? '[::1]' : '127.0.0.1'}:${server.port}`;
  if (options.allowLoopbackHttp && configured.protocol === 'http:' && !configured.port) expectedHost = new URL(url).host;
  return { url, async close() { if (!closed) { closed = true; await server.stop(true); } } };
}
