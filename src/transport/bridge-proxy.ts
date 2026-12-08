import { Agent, type ClientRequest, type IncomingMessage, type ServerResponse } from 'node:http';
import { Agent as HttpsAgent } from 'node:https';
import { createProxyServer } from 'httpxy';

export interface BridgeGrant {
  /** Stable identifier from the credential authority, never from a client identity header. */
  credentialId: string;
  /** Owned by the credential authority; abort before acknowledging revocation. */
  revoked: AbortSignal;
  expiresAt: number;
  /** Host-assigned principal to forward upstream; the caller's own header is always discarded. */
  principalId?: string;
  /** Host-minted `<appHost> <grant>` for the app's in-chat view; the caller's own header is always discarded. */
  appView?: string;
}

export interface BridgeProxyOptions {
  publicOrigin: string;
  publicPath: string;
  /** Immutable registered HTTP endpoint on the local frps listener. */
  upstream: string;
  upstreamAuthorization?: string;
  /** Trusted gateway-owned OAuth resource metadata, when this endpoint is an MCP resource. */
  resourceMetadataUrl?: string;
  authorize(request: IncomingMessage): BridgeGrant | null | Promise<BridgeGrant | null>;
  maxConcurrent: number;
  maxBodyBytes: number;
  maxDurationMs: number;
  /** Bounded diagnostics for refused requests (status, reason, request id); never headers, bodies or credentials. */
  report?(event: string, fields: Record<string, string | number>): void;
}

export interface BridgeProxy {
  handle(request: IncomingMessage, response: ServerResponse): Promise<void>;
  /** Irreversible for this publication. Stop new requests and terminate active access. */
  unpublish(): void;
  readonly activeRequests: number;
}

interface Exchange {
  request?: ClientRequest;
  response?: IncomingMessage;
  stopped: boolean;
  stop(status?: number, reason?: string): void;
}

const forwardedHeaders: Record<string, true | undefined> = {
  accept: true, 'content-type': true, 'content-length': true, origin: true, 'last-event-id': true,
};

/** One reviewed bridge endpoint, not an arbitrary URL proxy or an identity provider. */
export function createBridgeProxy(options: BridgeProxyOptions): BridgeProxy {
  options = { ...options };
  const origin = new URL(options.publicOrigin);
  const target = new URL(options.upstream);
  if (!['http:', 'https:'].includes(origin.protocol) || origin.origin !== options.publicOrigin) {
    throw new Error('publicOrigin must be an HTTP(S) origin');
  }
  if (!/^\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+$/.test(options.publicPath)) {
    throw new Error('publicPath must be an exact absolute endpoint path');
  }
  if (!['http:', 'https:'].includes(target.protocol) || !['127.0.0.1', '[::1]'].includes(target.hostname)
      || !target.port || target.username || target.password || target.search || target.hash) {
    throw new Error('upstream must be a registered loopback HTTP(S) endpoint with an explicit port');
  }
  for (const value of [options.maxConcurrent, options.maxBodyBytes, options.maxDurationMs]) {
    if (!Number.isSafeInteger(value) || value <= 0) throw new Error('request limits must be positive integers');
  }
  if (options.maxDurationMs > 2_147_483_647) throw new Error('request duration exceeds timer range');
  if (options.resourceMetadataUrl) {
    const metadata = new URL(options.resourceMetadataUrl);
    if (metadata.origin !== origin.origin || metadata.username || metadata.password || metadata.search || metadata.hash
      || !metadata.pathname.startsWith('/.well-known/oauth-protected-resource/')) throw new Error('Unapproved resource metadata URL');
  }

  const AgentType = target.protocol === 'https:' ? HttpsAgent : Agent;
  const agent = new AgentType({ keepAlive: true, maxSockets: options.maxConcurrent, maxFreeSockets: 2 });
  const proxy = createProxyServer({ agent, changeOrigin: true, xfwd: false, secure: true, followRedirects: false });
  const exchanges = new Map<IncomingMessage, Exchange>();
  const correlated = new Map<string, Exchange>();
  let controls = 0;
  let published = true;

  proxy.on('proxyReq', (upstream, request) => {
    const exchange = exchanges.get(request);
    if (!exchange || exchange.stopped) { upstream.destroy(); return; }
    exchange.request = upstream;
  });
  proxy.on('proxyRes', (upstream, request) => {
    const exchange = exchanges.get(request);
    if (!exchange || exchange.stopped) { upstream.destroy(); return; }
    exchange.response = upstream;
    upstream.headers['cache-control'] = 'no-store';
  });
  proxy.on('error', (_error, request) => {
    if (request) exchanges.get(request)?.stop(503);
  });

  return {
    get activeRequests() { return exchanges.size; },
    unpublish() {
      published = false;
      for (const exchange of exchanges.values()) exchange.stop(410);
      agent.destroy();
    },
    async handle(request, response) {
      const reject = (status: number, reason?: string) => {
        if (reason) options.report?.('request_rejected', { status, reason, ...(requestIdForReport ? { requestId: requestIdForReport } : {}) });
        response.writeHead(status, { 'cache-control': 'no-store', connection: 'close',
          ...(status === 401 && options.resourceMetadataUrl ? { 'www-authenticate': `Bearer resource_metadata="${options.resourceMetadataUrl}", scope="bridge:access"` } : {}) });
        response.end();
      };
      let requestIdForReport: string | undefined;
      const raw = request.url ?? '';
      const isControl = raw === options.publicPath + '/cancel';
      if (request.headers.host !== origin.host || (!isControl && raw.split('?')[0] !== options.publicPath) || raw.includes('#')) {
        reject(404, 'path_mismatch'); return;
      }
      if (!published) { reject(410, 'unpublished'); return; }
      if (!['GET', 'HEAD', 'POST', 'DELETE', 'OPTIONS'].includes(request.method ?? '')) { reject(405, 'method'); return; }
      if (isControl && request.method !== 'POST') { reject(405, 'method'); return; }
      if (request.headers.origin !== undefined && request.headers.origin !== origin.origin) { reject(403, 'origin_mismatch'); return; }
      const length = request.headers['content-length'];
      if (length !== undefined && (!/^\d+$/.test(length) || Number(length) > options.maxBodyBytes)) { reject(413, 'body_too_large'); return; }
      if (isControl ? controls >= 1 : exchanges.size - controls >= options.maxConcurrent) { reject(429, 'too_many_concurrent'); return; }
      const suppliedId = request.headers['x-axbridge-request-id'];
      if ((suppliedId !== undefined && (typeof suppliedId !== 'string' || !/^[a-f0-9-]{36}$/i.test(suppliedId)))
          || (isControl && suppliedId === undefined)) { reject(400, 'invalid_request_id'); return; }
      const requestId = suppliedId ?? crypto.randomUUID(); requestIdForReport = requestId;

      let expiryTimer: Timer | undefined;
      let grant: BridgeGrant | null = null;
      let correlationKey: string | undefined;
      let received = 0;
      const dispose = () => {
        clearTimeout(deadline);
        clearTimeout(expiryTimer);
        request.off('aborted', disconnected);
        request.socket.off('close', disconnected);
        request.off('data', limitBody);
        response.off('close', downstreamClosed);
        response.off('finish', completed);
        grant?.revoked.removeEventListener('abort', revoked);
        exchanges.delete(request);
        if (isControl) controls--;
        if (correlationKey) correlated.delete(correlationKey);
      };
      const exchange: Exchange = {
        stopped: false,
        stop(status, reason) {
          if (exchange.stopped) return;
          exchange.stopped = true;
          dispose();
          request.unpipe();
          if (status && !response.headersSent && !response.destroyed) reject(status, reason);
          else if (!response.writableFinished) {
            // Close the HTTP stream without inventing an application success/error.
            // SDKs may still require their own bounded timeout after an incomplete result.
            if (status) response.end();
            else response.destroy();
          }
          exchange.request?.destroy();
          exchange.response?.destroy();
        },
      };
      const disconnected = () => exchange.stop();
      const downstreamClosed = () => { if (!response.writableFinished) exchange.stop(); };
      const completed = () => { exchange.stopped = true; dispose(); };
      const revoked = () => exchange.stop(401);
      const limitBody = (chunk: Buffer) => {
        received += chunk.length;
        if (received > options.maxBodyBytes) exchange.stop(413);
      };
      const deadline = setTimeout(() => exchange.stop(504), options.maxDurationMs);
      exchanges.set(request, exchange);
      if (isControl) controls++;
      request.once('aborted', disconnected);
      request.socket.once('close', disconnected);
      response.once('close', downstreamClosed);
      response.once('finish', completed);
      try { grant = await options.authorize(request); }
      catch { exchange.stop(503, 'authorization_error'); return; }
      if (exchange.stopped) return;
      if (!grant || typeof grant.credentialId !== 'string' || !grant.credentialId || grant.revoked.aborted || !Number.isFinite(grant.expiresAt) || grant.expiresAt <= Date.now()) {
        exchange.stop(401, !grant ? 'unauthorized' : grant.revoked.aborted ? 'credential_revoked' : 'credential_expired'); return;
      }
      grant.revoked.addEventListener('abort', revoked, { once: true });
      if (grant.revoked.aborted) { revoked(); return; }
      expiryTimer = setTimeout(revoked, Math.min(grant.expiresAt - Date.now(), options.maxDurationMs));
      const key = grant.credentialId + ':' + requestId;
      if (isControl) {
        const selected = correlated.get(key);
        if (!selected) { exchange.stop(404, 'cancel_target_unknown'); return; }
        selected.stop(409);
        reject(202);
        return;
      }
      if (correlated.has(key)) { exchange.stop(409, 'duplicate_request_id'); return; }
      correlationKey = key;
      correlated.set(key, exchange);
      response.setHeader('x-axbridge-request-id', requestId);

      // An application context/identity header is never accepted from the caller.
      for (const name of Object.keys(request.headers)) {
        if (name !== 'host' && !Object.hasOwn(forwardedHeaders, name) && !name.startsWith('mcp-')) delete request.headers[name];
      }
      if (options.upstreamAuthorization) request.headers.authorization = options.upstreamAuthorization;
      if (grant.principalId) request.headers['x-axbridge-principal'] = grant.principalId;
      if (grant.appView) request.headers['x-axbridge-app-view'] = grant.appView;
      // Adding a data listener must not drain an already buffered upload before httpxy pipes it.
      request.pause();
      request.on('data', limitBody);
      const upstream = new URL(target);
      const query = raw.indexOf('?');
      if (query >= 0) upstream.search = raw.slice(query);
      try { await proxy.web(request, response, { target: upstream, ignorePath: true, proxyTimeout: options.maxDurationMs }); }
      catch { exchange.stop(503); }
    },
  };
}
