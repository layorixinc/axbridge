import { Agent, type IncomingMessage, type ServerResponse } from 'node:http';
import { createProxyServer } from 'httpxy';

export interface AppRelay { handle(request: IncomingMessage, response: ServerResponse): Promise<void>; close(): void }

function loopbackOrigin(value: string): URL {
  const url = new URL(value);
  if (url.origin !== value || url.protocol !== 'http:' || !['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname) || !url.port || url.username || url.password)
    throw new TypeError('Approved app origin must be a literal loopback HTTP origin with a port');
  if (url.hostname === 'localhost') url.hostname = '127.0.0.1';
  return url;
}

/**
 * Connector-side forwarder for the app's own web UI: only requests the authenticated host gateway marked `x-axbridge-route: app`
 * reach the one approved loopback origin, with the app's public hostname restored as Host and every axbridge header removed
 * except the trusted principal. Not a general proxy: the destination is fixed at construction from the operator's consent.
 */
export function createAppRelay(options: { origin: string }): AppRelay {
  const target = loopbackOrigin(options.origin);
  const agent = new Agent({ keepAlive: true, maxSockets: 64, maxFreeSockets: 4 });
  const proxy = createProxyServer({ agent, changeOrigin: false, xfwd: false, followRedirects: false });
  proxy.on('error', (_error, _request, response) => { const r = response as ServerResponse | undefined; if (r && !r.headersSent && !r.destroyed) r.writeHead(502, { 'cache-control': 'no-store' }).end(); else r?.destroy(); });
  return {
    close() { agent.destroy(); },
    async handle(request, response) {
      if (request.headers['x-axbridge-route'] !== 'app') { response.writeHead(404).end(); return; }
      const appHost = request.headers['x-axbridge-app-host'];
      if (typeof appHost !== 'string' || !/^[a-z0-9.-]{1,253}$/.test(appHost)) { response.writeHead(400).end(); return; }
      const principal = request.headers['x-axbridge-principal'];
      for (const name of Object.keys(request.headers)) {
        if (name === 'authorization' || name.startsWith('x-axbridge-') || name.startsWith('x-forwarded-') || name === 'forwarded' || name === 'connection') delete request.headers[name];
      }
      request.headers.host = appHost;
      if (typeof principal === 'string') request.headers['x-axbridge-principal'] = principal;
      try { await proxy.web(request, response, { target: target.origin, ignorePath: false, proxyTimeout: 3_600_000 }); }
      catch { if (!response.headersSent && !response.destroyed) response.writeHead(502).end(); else response.destroy(); }
    },
  };
}
