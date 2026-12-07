import { randomBytes, timingSafeEqual } from 'node:crypto';
import * as z from 'zod/v4';
import { PublicationSchema } from '../mcp/publication';
import { endpointSchema, identifier, jsonSafe, localEndpoint } from '../mcp/policy';
import { isPublicOrigin } from '../config/endpoints';
import { SetupError, type SetupBackend } from './contracts';
import { setupHtml, setupJs, setupCss } from './ui';
const MAX_BODY = 65536;
const secret = z.string().min(1).max(4096).refine(value => !value.includes('\0'));
const bearer = z.string().min(1).max(16384).refine(value => !/[\u0000-\u0020\u007f]/.test(value));
const origin = z.string().max(2048).refine(isPublicOrigin);
const consent = z.literal(true), id = z.object({ id: z.uuid() }).strict();
const schemas = {
  discover: z.object({ endpoint: endpointSchema, bearerToken: bearer.optional(), consent, profileId: z.uuid().optional() }).strict(),
  manifest: z.object({ url: z.string().max(2048).refine(value => { try { const url = new URL(value); return localEndpoint(url.origin + url.pathname) && !url.search && !url.hash && url.pathname !== '/'; } catch { return false; } }), consent }).strict(),
  create: z.object({ displayName: z.string().trim().min(1).max(100), hostOrigin: origin, tunnelOrigin: origin, publication: PublicationSchema,
    passphrase: secret, confirmPassphrase: secret, enrollmentToken: z.string().regex(/^axenr1_[A-Za-z0-9_-]{43}$/),
    upstreamBearerToken: bearer.optional(), consent, appOrigin: z.string().max(2048).optional(), appConsent: z.boolean().optional() }).strict().refine(value => value.passphrase === value.confirmPassphrase),
  unlock: id.extend({ passphrase: secret }).strict(),
  update: id.extend({ expectedRevision: z.number().int().positive(), publication: PublicationSchema, upstreamBearerToken: bearer.optional(),
    replaceUpstreamSecret: z.boolean(), consent }).strict(),
  start: id, stop: id, lock: id, remove: id.extend({ confirm: z.literal(true) }).strict(),
  test: z.object({ publication: PublicationSchema, name: identifier, args: z.record(z.string(), z.unknown()).refine(value => jsonSafe(value)),
    confirmWrite: z.boolean(), bearerToken: bearer.optional(), consent, profileId: z.uuid().optional() }).strict(),
};
async function bodyText(request: Request): Promise<string> {
  if (Number(request.headers.get('content-length') ?? 0) > MAX_BODY) throw new SetupError(413, 'request_too_large');
  if (!request.body) throw new SetupError(400, 'invalid_request');
  const reader = request.body.getReader(), parts: Uint8Array[] = []; let size = 0, expired = false;
  const cancel = () => { void reader.cancel().catch(() => {}); };
  const timer = setTimeout(() => { expired = true; cancel(); }, 5000);
  request.signal.addEventListener('abort', cancel, { once: true });
  try {
    for (;;) { const { value, done } = await reader.read(); if (expired) throw new SetupError(408, 'request_timeout'); if (done) break;
      size += value.length; if (size > MAX_BODY) throw new SetupError(413, 'request_too_large'); parts.push(value); }
    return Buffer.concat(parts, size).toString('utf8');
  } finally { clearTimeout(timer); request.signal.removeEventListener('abort', cancel); await reader.cancel().catch(() => {}); }
}
function matches(supplied: string | null, expected: Buffer) {
  if (supplied === null || supplied.length !== expected.length) return false;
  const bytes = Buffer.from(supplied); return bytes.length === expected.length && timingSafeEqual(bytes, expected);
}
function headers(type: string, scriptNonce?: string) {
  return { 'content-type': type, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer', 'x-content-type-options': 'nosniff',
    'content-security-policy': `default-src 'none'; script-src ${scriptNonce ? "'nonce-" + scriptNonce + "'" : "'self'"}; style-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'` };
}
export async function startSetupServer(options: { backend: SetupBackend; signal: AbortSignal; report?(event: string, fields: Record<string, string | number>): void }) {
  const bootstrapSecret = randomBytes(32).toString('base64url'), bootstrapBytes = Buffer.from(bootstrapSecret);
  const browserCapability = randomBytes(32).toString('base64url'), bearerBytes = Buffer.from('Bearer ' + browserCapability);
  const lifetime = new AbortController(); let used = false, pending = 0, closed = false, origin = '';
  const bootstrapExpires = performance.now() + 60000;
  const response = (value: unknown, status = 200) => Response.json(value, { status, headers: headers('application/json; charset=utf-8') });
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, idleTimeout: 60, maxRequestBodySize: MAX_BODY, async fetch(request) {
    if (closed) return response({ code: 'setup_closed' }, 503);
    const url = new URL(request.url), suppliedOrigin = request.headers.get('origin');
    if (request.headers.get('host') !== new URL(origin).host || url.origin !== origin || url.search) return response({ code: 'invalid_host_or_url' }, 403);
    if (request.method === 'GET' && ['/', '/setup.js', '/setup.css'].includes(url.pathname)) {
      if (url.pathname === '/') return new Response(setupHtml(), { headers: headers('text/html; charset=utf-8') });
      return new Response(url.pathname === '/setup.js' ? setupJs : setupCss, { headers: headers(url.pathname === '/setup.js' ? 'text/javascript; charset=utf-8' : 'text/css; charset=utf-8') });
    }
    if (pending >= 4) return response({ code: 'setup_busy' }, 429);
    const bootstrap = url.pathname === '/bootstrap';
    if (bootstrap) {
      if (request.method !== 'POST' || (suppliedOrigin !== null && suppliedOrigin !== 'null' && suppliedOrigin !== origin)) return response({ code: 'invalid_origin' }, 403);
      if (request.headers.get('content-type')?.split(';')[0]?.trim() !== 'application/x-www-form-urlencoded') return response({ code: 'invalid_content_type' }, 415);
    } else {
      if (!url.pathname.startsWith('/api/')) return response({ code: 'not_found' }, 404);
      if (!matches(request.headers.get('authorization'), bearerBytes) || !used) return response({ code: 'setup_authentication_required' }, 401);
      if ((suppliedOrigin !== null && suppliedOrigin !== origin) || (request.method === 'POST' && suppliedOrigin !== origin)) return response({ code: 'invalid_origin' }, 403);
    }
    pending++;
    try {
      if (bootstrap) {
        if (performance.now() > bootstrapExpires) return response({ code: 'bootstrap_expired_reopen_setup' }, 403);
        const fields = new URLSearchParams(await bodyText(request));
        if (fields.size !== 1 || !matches(fields.get('secret'), bootstrapBytes)) return response({ code: 'invalid_bootstrap' }, 401);
        if (used) return response({ code: 'bootstrap_already_used' }, 409);
        used = true; const nonce = randomBytes(24).toString('base64url');
        const html = '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="setup-capability" content="' + browserCapability
          + '"><title>Opening axbridge setup</title><body><p>Opening private connector setup…</p><script nonce="' + nonce
          + '">sessionStorage.setItem("axbridge.setup.capability",document.querySelector("meta[name=setup-capability]").content);location.replace("/");</script></body></html>';
        return new Response(html, { headers: headers('text/html; charset=utf-8', nonce) });
      }
      if (url.pathname === '/api/profiles' && request.method === 'GET') return response({ profiles: await options.backend.list() });
      if (request.method !== 'POST') return response({ code: 'method_not_allowed' }, 405);
      if (request.headers.get('content-type')?.split(';')[0]?.trim() !== 'application/json') return response({ code: 'invalid_content_type' }, 415);
      const key = url.pathname === '/api/discover' ? 'discover' : url.pathname === '/api/test' ? 'test' : url.pathname === '/api/manifest' ? 'manifest' : url.pathname.slice('/api/profiles/'.length);
      if (!(key in schemas) || (url.pathname !== '/api/' + key && url.pathname !== '/api/profiles/' + key)) return response({ code: 'not_found' }, 404);
      let value: unknown;
      try { value = JSON.parse(await bodyText(request)); } catch (error) { if (error instanceof SetupError) throw error; throw new SetupError(400, 'invalid_request'); }
      const signal = AbortSignal.any([lifetime.signal, options.signal, request.signal]);
      // Keep parsing and backend dispatch coupled so unknown methods cannot become arbitrary property calls.
      switch (key) {
        case 'discover': return response({ tools: await options.backend.discover(schemas.discover.parse(value), signal) });
        case 'manifest': return response({ publication: await options.backend.manifest(schemas.manifest.parse(value), signal) });
        case 'create': return response({ profile: await options.backend.create(schemas.create.parse(value), signal) });
        case 'unlock': return response({ profile: await options.backend.unlock(schemas.unlock.parse(value), signal) });
        case 'update': return response({ profile: await options.backend.update(schemas.update.parse(value), signal) });
        case 'start': return response({ profile: await options.backend.start(schemas.start.parse(value), signal) });
        case 'stop': return response({ profile: await options.backend.stop(schemas.stop.parse(value), signal) });
        case 'lock': return response({ profile: await options.backend.lock(schemas.lock.parse(value), signal) });
        case 'remove': await options.backend.remove(schemas.remove.parse(value), signal); return response({});
        case 'test': return response({ result: await options.backend.test(schemas.test.parse(value), signal) });
        default: return response({ code: 'not_found' }, 404);
      }
    } catch (error) {
      const code = error instanceof SetupError && /^[a-z0-9_]{1,80}$/.test(error.code) ? error.code : error instanceof z.ZodError ? 'invalid_request' : 'setup_operation_failed';
      const status = error instanceof SetupError ? error.status : error instanceof z.ZodError ? 400 : 503;
      options.report?.('setup_request_failed', { path: url.pathname, status, code, ...(code === 'setup_operation_failed' && error instanceof Error ? { error: error.name } : {}) });
      return response({ code }, status);
    } finally { pending--; }
  } });
  origin = server.url.origin;
  let closing: Promise<void> | undefined;
  function close() { return closing ??= (async () => { closed = true; lifetime.abort(); options.signal.removeEventListener('abort', aborted); await server.stop(true); })(); }
  const aborted = () => { void close().catch(() => {}); }; options.signal.addEventListener('abort', aborted, { once: true }); if (options.signal.aborted) aborted();
  return { origin, bootstrapSecret, close };
}
