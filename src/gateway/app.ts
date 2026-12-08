import { Agent, type IncomingMessage, type ServerResponse } from 'node:http';
import { createProxyServer } from 'httpxy';
import { bridgeIdFromAppHost } from '../bridge/model';
import type { BridgeMembership } from '../bridge/policy';
import type { BindingRegistry, BridgeCatalog } from '../bridge/ports';
import type { RouteLimits } from '../config/host';
import type { AppSessions } from './app-sessions';

export const APP_SESSION_COOKIE = '__Host-axbridge_app';
export const APP_SESSION_PATH = '/_axbridge/session';

export interface AppGatewayOptions {
  publicOrigin: string;
  /** Serves the unified MCP address `https://<bridge>.<suffix>/mcp` (bearer, never cookies) and its protected-resource metadata. */
  mcp?: {
    handle(request: IncomingMessage, response: ServerResponse): Promise<void>; resource: string; authorizationServer: string; scopes: readonly string[];
    /** The issuer's own authorization-server metadata, served unchanged on app hosts for clients that probe the server origin. */
    authorizationMetadata(): Promise<Response>;
  };
  appHostSuffix: string;
  sessions: AppSessions;
  bridges: BridgeCatalog;
  bindings: BindingRegistry;
  members?: BridgeMembership;
  limits: RouteLimits;
  report?(event: string, fields: Record<string, string | number>): void;
}
export interface AppGateway { handle(request: IncomingMessage, response: ServerResponse): Promise<void>; close(): void }

/** Local path only: no scheme, authority or protocol-relative form. */
export function isLocalNext(value: string): boolean { return /^\/(?!\/)[^\s]*$/.test(value) && !value.includes('\\') && value.length <= 2048; }
/** Static, script-free page for a spent or unknown view grant without a live session (it is shown inside the chat's frame). */
const EXPIRED_VIEW_PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>View link expired</title></head>'
  + '<body style="margin:0;padding:24px;font:14px/1.5 system-ui,sans-serif;background:#111;color:#ddd">'
  + '<p><strong>This view link has expired.</strong> Ask the assistant to open the view again, or use "Open in a new tab" above.</p></body></html>';

function cookieValue(header: string | undefined, name: string): { value: string | null; rest: string } {
  if (!header) return { value: null, rest: '' };
  let value: string | null = null; const rest: string[] = [];
  for (const part of header.split(';')) {
    const trimmed = part.trim(); if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq > 0 && trimmed.slice(0, eq) === name) value = trimmed.slice(eq + 1); else rest.push(trimmed);
  }
  return { value, rest: rest.join('; ') };
}

/**
 * Browser access to a published app at `<bridge>.<suffix>`: an app-host cookie (minted from a one-time grant issued by the
 * public origin) selects the principal; the bridge's live binding is reached through frps with the connector's relay secret.
 * Admission (owner or member, published, bound) is re-evaluated on every request, so revocation and unpublish take effect immediately.
 */
export function createAppGateway(options: AppGatewayOptions): AppGateway {
  const agent = new Agent({ keepAlive: true, maxSockets: options.limits.maxConcurrent * 4, maxFreeSockets: 4 });
  const proxy = createProxyServer({ agent, changeOrigin: true, xfwd: false, followRedirects: false });
  const active = new Map<string, number>();
  let closed = false;
  proxy.on('error', (_error, _request, response) => { const r = response as ServerResponse | undefined; if (r && !r.headersSent && !r.destroyed) r.writeHead(502, { 'cache-control': 'no-store' }).end(); else r?.destroy(); });
  return {
    close() { closed = true; agent.destroy(); },
    async handle(request, response) {
      const host = request.headers.host ?? '', id = bridgeIdFromAppHost(host, options.appHostSuffix);
      const reject = (status: number, reason: string, headers: Record<string, string> = {}) => {
        options.report?.('app_rejected', { status, reason, ...(id ? { bridgeId: id } : {}), method: request.method ?? '' });
        response.writeHead(status, { 'cache-control': 'no-store', ...headers }).end();
      };
      if (closed) { reject(503, 'gateway_closed'); return; }
      if (!id) { reject(404, 'not_an_app_host'); return; }
      const raw = request.url ?? '/';
      if (raw.includes('#') || raw.length > 8192) { reject(400, 'bad_path'); return; }
      const path = raw.split('?')[0]!, appHost = host.split(':')[0]!;
      const url = new URL(raw, 'http://app.invalid');
      // Agent discovery (RFC 9728 path-suffixed and root forms, RFC 8414/OIDC metadata): always JSON, never cookies or a login redirect.
      if (options.mcp && (path === '/.well-known/oauth-protected-resource/mcp' || path === '/.well-known/oauth-protected-resource')) {
        if (request.method !== 'GET') { reject(405, 'method'); return; }
        const registration = options.bridges.get(id);
        if (!registration || registration.desiredState !== 'published') { reject(404, 'bridge_unknown'); return; }
        response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' })
          .end(JSON.stringify({ resource: options.mcp.resource, authorization_servers: [options.mcp.authorizationServer], scopes_supported: options.mcp.scopes, bearer_methods_supported: ['header'] }));
        return;
      }
      if (options.mcp && (path === '/.well-known/oauth-authorization-server' || path === '/.well-known/openid-configuration')) {
        if (request.method !== 'GET') { reject(405, 'method'); return; }
        const registration = options.bridges.get(id);
        if (!registration || registration.desiredState !== 'published') { reject(404, 'bridge_unknown'); return; }
        const metadata = await options.mcp.authorizationMetadata();
        if (!metadata.ok) { await metadata.body?.cancel(); reject(502, 'metadata_unavailable'); return; }
        response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(await metadata.text());
        return;
      }
      if (path === APP_SESSION_PATH) {
        if (request.method !== 'GET') { reject(405, 'method'); return; }
        const next = url.searchParams.get('next') ?? '/';
        if (!isLocalNext(next)) { reject(400, 'bad_next'); return; }
        const token = options.sessions.redeem(url.searchParams.get('grant') ?? '', appHost);
        if (!token) {
          // Chat hosts replay the stored tool result when they re-render a view, so the frame presents a spent grant again.
          // A live session already bound to this app host and bridge continues as it is; nothing new is minted.
          const existing = cookieValue(request.headers.cookie, APP_SESSION_COOKIE).value;
          const live = existing ? options.sessions.lookup(existing) : null;
          if (live && live.appHost === appHost && live.bridgeId === id) {
            options.report?.('app_session_reused', { bridgeId: id });
            response.writeHead(302, { location: next, 'cache-control': 'no-store' }).end();
            return;
          }
          options.report?.('app_rejected', { status: 403, reason: 'grant_rejected', bridgeId: id, method: 'GET' });
          response.writeHead(403, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'", 'x-content-type-options': 'nosniff' })
            .end(EXPIRED_VIEW_PAGE);
          return;
        }
        options.report?.('app_session_started', { bridgeId: id });
        // partitioned=1: the view runs inside a chat host's sandbox (third-party context), so the cookie must be SameSite=None and partitioned (CHIPS); same binding and lifetime.
        const site = url.searchParams.get('partitioned') === '1' ? 'SameSite=None; Partitioned' : 'SameSite=Lax';
        response.writeHead(302, { location: next, 'cache-control': 'no-store', 'set-cookie': `${APP_SESSION_COOKIE}=${token}; Path=/; Secure; HttpOnly; ${site}; Max-Age=43200` }).end();
        return;
      }
      const registration = options.bridges.get(id);
      if (!registration) { reject(404, 'bridge_unknown'); return; }
      if (options.mcp && (path === '/mcp' || path === '/mcp/cancel')) {
        // Agent traffic: bearer-authenticated by the bridge proxy; app-host cookies are never consulted or forwarded here.
        delete request.headers.cookie;
        await options.mcp.handle(request, response); return;
      }
      const cookie = cookieValue(request.headers.cookie, APP_SESSION_COOKIE);
      const session = cookie.value ? options.sessions.lookup(cookie.value) : null;
      if (!session || session.appHost !== appHost || session.bridgeId !== id) {
        if (request.method === 'GET' || request.method === 'HEAD') {
          const login = `${options.publicOrigin}/auth/app?host=${encodeURIComponent(appHost)}&next=${encodeURIComponent(raw)}`;
          reject(302, 'session_required', { location: login });
        } else reject(401, 'session_required');
        return;
      }
      if (registration.desiredState !== 'published') { reject(404, 'bridge_unpublished'); return; }
      const admitted = session.principalId === registration.ownerId || Boolean(options.members?.isMember(id, session.principalId));
      if (!admitted) { reject(403, 'not_admitted'); return; }
      const lease = options.bindings.get(id);
      if (!lease || lease.invalidated.aborted || lease.binding.connectorId !== registration.connectorId || lease.binding.bridgeRevision !== registration.revision) {
        reject(503, !lease ? 'connector_not_bound' : 'binding_stale'); return;
      }
      if ((active.get(id) ?? 0) >= options.limits.maxConcurrent * 4) { reject(429, 'too_many_concurrent'); return; }
      const length = request.headers['content-length'];
      if (length !== undefined && (!/^\d+$/.test(length) || Number(length) > options.limits.maxBodyBytes)) { reject(413, 'body_too_large'); return; }
      // Only the app's own cookies cross the relay; axbridge identity, forwarding and authorization headers never do.
      for (const name of Object.keys(request.headers)) {
        if (name === 'authorization' || name.startsWith('x-axbridge-') || name.startsWith('x-forwarded-') || name === 'forwarded') delete request.headers[name];
      }
      if (cookie.rest) request.headers.cookie = cookie.rest; else delete request.headers.cookie;
      request.headers.authorization = lease.upstreamAuthorization;
      request.headers['x-axbridge-route'] = 'app';
      request.headers['x-axbridge-app-host'] = appHost;
      request.headers['x-axbridge-principal'] = session.principalId;
      active.set(id, (active.get(id) ?? 0) + 1);
      let received = 0;
      const limit = (chunk: Buffer) => { received += chunk.length; if (received > options.limits.maxBodyBytes) { request.destroy(); response.destroy(); } };
      const stop = () => { if (!response.destroyed) response.destroy(); };
      const timer = setTimeout(stop, 3_600_000);
      const invalidated = () => stop();
      lease.invalidated.addEventListener('abort', invalidated, { once: true });
      const done = () => { clearTimeout(timer); lease.invalidated.removeEventListener('abort', invalidated); request.off('data', limit); active.set(id, (active.get(id) ?? 1) - 1); };
      response.once('close', done);
      request.pause(); request.on('data', limit);
      // The binding upstream names the MCP path; the app relay owns the whole path space of the forward port.
      try { await proxy.web(request, response, { target: new URL(lease.binding.upstream).origin, ignorePath: false, proxyTimeout: 3_600_000 }); }
      catch { if (!response.headersSent && !response.destroyed) reject(502, 'relay_error'); else response.destroy(); }
    },
  };
}
