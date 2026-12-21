import * as z from 'zod/v4';
import type { PublicationService } from '../bridge/service';
import { PublicationError } from '../bridge/publications';
import type { EnrollmentService } from '../connector/enrollment-service';
import { EnrollmentError } from '../connector/enrollment-records';
import { IdentityGrantError } from '../identity/token-response';

export type OwnerManagement = (request: Request) => Promise<Response>;

/** Browser session to existing owner services. Management credentials never enter the response. */
export function createOwnerManagement(options: {
  publicOrigin: string; publication: PublicationService; enrollment: EnrollmentService;
  /** Live bridge names owned by the signed-in owner (catalog, not configuration). */
  bridgeIds(): readonly string[];
  hostedResource: string;
  /** Zone for each bridge's app UI hostname, when the host serves one. */
  appHostSuffix?: string;
  issue(headers: Headers): Promise<{ access_token: string } | null>;
}): OwnerManagement {
  const json = (value: unknown, status = 200) => Response.json(value, { status, headers: {
    'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
  } });
  return async request => {
    try {
      const url = new URL(request.url), path = url.pathname;
      if (request.headers.get('host') !== new URL(options.publicOrigin).host || url.search || url.hash) return json({ code: 'invalid_owner_request' }, 400);
      if (request.headers.get('sec-fetch-site') === 'cross-site'
          || (request.headers.has('origin') && request.headers.get('origin') !== options.publicOrigin)
          || (request.method !== 'GET' && request.headers.get('origin') !== options.publicOrigin)) return json({ code: 'owner_origin_forbidden' }, 403);
      if (!['GET', 'POST'].includes(request.method)) return json({ code: 'method_not_allowed' }, 405);
      if (request.method === 'POST' && request.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !== 'application/json') return json({ code: 'json_required' }, 415);
      // Ignore presented bearer/identity headers: only the existing framework owner session can issue this grant.
      const headers = new Headers({ cookie: request.headers.get('cookie') ?? '' });
      const grant = await options.issue(headers);
      if (!grant) return json({ code: 'owner_session_required' }, 401);
      request.signal.throwIfAborted();
      const authorization = 'Bearer ' + grant.access_token;
      if (request.method === 'GET') {
        if (path === '/owner/bridges') {
          const bridges = [];
          for (const bridgeId of options.bridgeIds()) {
            try {
              const view = await options.publication.getBridge(authorization, bridgeId);
              const enrollments = await options.enrollment.recent(authorization, bridgeId);
              bridges.push({ bridgeId, view, enrollments });
            } catch (error) {
              if (!(error instanceof PublicationError) || error.code !== 'bridge_not_found') throw error;
            }
          }
          return json({ version: 1, bridges, hostedResource: options.hostedResource, ...(options.appHostSuffix ? { appHostSuffix: options.appHostSuffix } : {}) });
        }
        const operation = /^\/owner\/operations\/([a-f0-9-]{36})$/.exec(path);
        if (operation) return json(await options.publication.getOperation(authorization, operation[1]!));
        const reconciled = /^\/owner\/requests\/([a-f0-9-]{36})$/.exec(path);
        if (reconciled) return json(await options.publication.getRequestOperation(authorization, reconciled[1]!));
        const enrollment = /^\/owner\/enrollments\/([a-f0-9-]{36})$/.exec(path);
        if (enrollment) return json(await options.enrollment.status(authorization, z.uuid().parse(enrollment[1])));
      } else {
        const text = await request.text();
        if (Buffer.byteLength(text) > 4096) return json({ code: 'owner_body_too_large' }, 413);
        const body: unknown = JSON.parse(text); request.signal.throwIfAborted();
        if (path === '/owner/bridges') return json(await options.publication.createBridge(authorization, body), 201);
        const removal = /^\/owner\/bridges\/([a-z0-9-]{1,63})\/delete$/.exec(path);
        if (removal) {
          // Terminal, owner-confirmed: enrollments and member credentials for this bridge are revoked, access ends, the name is tombstoned.
          if (!body || typeof body !== 'object' || !('bridgeId' in body) || body.bridgeId !== removal[1] || !('confirm' in body) || body.confirm !== true) return json({ code: 'bridge_path_mismatch' }, 400);
          const enrollments = await options.enrollment.revokeBridge(authorization, removal[1]!);
          const result = await options.publication.deleteBridge(authorization, removal[1]!);
          return json({ version: 1, ...result, enrollments });
        }
        const publication = /^\/owner\/bridges\/([a-z0-9-]{1,63})\/publication$/.exec(path);
        if (publication) {
          if (!body || typeof body !== 'object' || !('bridgeId' in body) || body.bridgeId !== publication[1]) return json({ code: 'bridge_path_mismatch' }, 400);
          const receipt = await options.publication.setPublication(authorization, body);
          return json(receipt, receipt.phase === 'accepted' ? 202 : 200);
        }
        if (path === '/owner/enrollments') {
          const parsed = z.object({ version: z.literal(1), requestId: z.uuid(), bridgeId: z.string(), ttlSeconds: z.number().int().min(1).max(600) }).strict().parse(body);
          return json(await options.enrollment.invite(authorization, { requestId: parsed.requestId, bridgeId: parsed.bridgeId, ttlSeconds: parsed.ttlSeconds }), 201);
        }
        const extend = /^\/owner\/enrollments\/([a-f0-9-]{36})\/extend$/.exec(path);
        if (extend) {
          z.object({ version: z.literal(1) }).strict().parse(body);
          return json(await options.enrollment.extend(authorization, z.uuid().parse(extend[1])));
        }
        const revoke = /^\/owner\/enrollments\/([a-f0-9-]{36})\/revoke$/.exec(path);
        if (revoke) {
          z.object({ version: z.literal(1) }).strict().parse(body);
          return json(await options.enrollment.revoke(authorization, z.uuid().parse(revoke[1])));
        }
      }
      return json({ code: 'not_found' }, 404);
    } catch (error) {
      if (error instanceof IdentityGrantError) {
        const response = json({ code: error.code }, error.status);
        if (error.retryAfterSeconds !== undefined) response.headers.set('retry-after', String(error.retryAfterSeconds));
        return response;
      }
      if (error instanceof PublicationError || error instanceof EnrollmentError) return json({ code: error.code,
        ...(error instanceof EnrollmentError && error.operationId ? { operationId: error.operationId } : {}) }, error.status);
      if (error instanceof SyntaxError || error instanceof z.ZodError) return json({ code: 'invalid_owner_request' }, 400);
      return json({ code: 'owner_management_unavailable' }, 503);
    }
  };
}
