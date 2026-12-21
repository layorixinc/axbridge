import { bridgeIdFromAppHost } from '../bridge/model';
import { createServer, type IncomingMessage } from 'node:http';
import { createProxyServer } from 'httpxy';

export interface HostRoutes { gateway: string; management: string; enrollment: string; bindings: string; app?: string }
function privateOrigin(value: string) {
  const url = new URL(value);
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || url.origin !== value) throw new Error('Private owned component origin required');
  return url;
}

/** Authentication is available for native OIDC discovery before application routes are activated. */
export async function startHostListener(options: { publicOrigin: string; port: number; identity: string; appHostSuffix?: string }) {
  const expectedHost = new URL(options.publicOrigin).host, identity = privateOrigin(options.identity);
  const appHost = (host: string | undefined) => Boolean(options.appHostSuffix && host && bridgeIdFromAppHost(host, options.appHostSuffix));
  let routes: (Record<Exclude<keyof HostRoutes, 'app'>, URL> & { app?: URL }) | undefined, closing: Promise<void> | undefined;
  const targets = new Map<IncomingMessage, { url: URL; control: boolean; timer: Timer }>();
  const proxy = createProxyServer({ xfwd: false, changeOrigin: false, followRedirects: false });
  proxy.on('proxyReq', (upstream, request) => {
    const target = targets.get(request);
    if (target?.control) upstream.setHeader('host', target.url.host);
  });
  proxy.on('error', (_error, request) => { request?.socket.destroy(); });
  const server = createServer((request, response) => {
    const reject = (status: number) => { response.writeHead(status, { 'cache-control': 'no-store', connection: 'close' }); response.end(); };
    if (closing) { reject(503); return; }
    if (request.url?.includes('#')) { reject(403); return; }
    if (request.headers.host !== expectedHost) {
      // App hostnames carry the app's own paths; the app gateway authenticates and admits them. Any other host is refused.
      if (!appHost(request.headers.host)) { reject(403); return; }
      if (!routes?.app) { reject(503); return; }
      if (targets.size >= 256) { reject(429); return; }
      for (const name of Object.keys(request.headers)) if (name.startsWith('x-forwarded-') || name === 'forwarded' || name.startsWith('x-axbridge-')) delete request.headers[name];
      const timer = setTimeout(() => { request.destroy(); response.destroy(); }, 3_600_000);
      targets.set(request, { url: routes.app, control: false, timer });
      const dispose = () => { clearTimeout(timer); targets.delete(request); };
      response.once('close', dispose); response.once('finish', dispose);
      void proxy.web(request, response, { target: routes.app, proxyTimeout: 3_600_000 }).catch(() => { response.destroy(); dispose(); });
      return;
    }
    const path = (request.url ?? '').split('?')[0]!;
    const auth = /^\/auth\/(?:jwks|\.well-known\/(?:openid-configuration|oauth-authorization-server)|oauth2\/(?:token|introspect|revoke|authorize|consent)|sign-in\/email|sign-out|login|consent|access|app|ui\.(?:js|css))$/.test(path)
      || /^\/owner\/(?:access-token|hosted-clients\/(?:revoke|reset)|members(?:\/revoke)?|api-keys(?:\/revoke)?)$/.test(path)
      || path === '/.well-known/oauth-authorization-server/auth' || path === '/.well-known/oauth-authorization-server' || path === '/.well-known/openid-configuration'
      || path === '/authorize' || path === '/token' || path === '/register' || /^\/\.well-known\/oauth-protected-resource\/b\/[a-z0-9-]{1,63}\/mcp$/.test(path);
    const owner = path === '/' || path === '/owner' || /^\/owner\/(?:ui\.(?:js|css)|bridges(?:\/[a-z0-9-]{1,63}\/(?:publication|delete))?|(?:operations|requests)\/[a-f0-9-]{36}|enrollments(?:\/[a-f0-9-]{36}(?:\/(?:revoke|extend))?)?)$/.test(path);
    const gateway = /^\/b\/[a-z0-9-]{1,63}\/mcp(?:\/cancel)?$/.test(path);
    const binding = /^\/bindings\/(reserve|status|withdraw)$/.test(path);
    const management = path === '/bridges' || /^\/bridges\/[a-z0-9-]{1,63}(?:\/publication)?$/.test(path) || /^\/operations\/[a-f0-9-]{36}$/.test(path);
    const enrollment = path === '/enrollments' || /^\/enrollments\/(redeem|[a-f0-9-]{36}(?:\/revoke)?)$/.test(path) || /^\/connectors\/(renew|abandon)$/.test(path);
    if (!auth && !owner && !gateway && !binding && !management && !enrollment) { reject(404); return; }
    if (auth && request.url?.includes('?') && !['/auth/oauth2/authorize', '/auth/login', '/auth/consent', '/auth/app', '/authorize'].includes(path)) { reject(400); return; }
    if (!auth && !owner && !routes) { reject(503); return; }
    if (targets.size >= 64) { reject(429); return; }
    if (!gateway && request.headers['content-length'] && Number(request.headers['content-length']) > 65536) { reject(413); return; }
    for (const name of Object.keys(request.headers)) if (name.startsWith('x-forwarded-') || name === 'forwarded' || name.startsWith('x-axbridge-actor')) delete request.headers[name];
    const target = auth || owner ? identity : gateway ? routes!.gateway : binding ? routes!.bindings : management ? routes!.management : routes!.enrollment;
    const timer = setTimeout(() => { request.destroy(); response.destroy(); }, gateway ? 130_000 : 20_000);
    targets.set(request, { url: target, control: binding, timer });
    const dispose = () => { clearTimeout(timer); targets.delete(request); };
    response.once('close', dispose); response.once('finish', dispose);
    void proxy.web(request, response, { target, proxyTimeout: gateway ? 130_000 : 20_000 }).catch(() => { response.destroy(); dispose(); });
  });
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(options.port, '127.0.0.1', resolve); });
  return {
    activate(next: HostRoutes) {
      if (routes || closing) throw new Error('Host routes cannot be reactivated');
      const validated = { gateway: privateOrigin(next.gateway), management: privateOrigin(next.management),
        enrollment: privateOrigin(next.enrollment), bindings: privateOrigin(next.bindings), ...(next.app ? { app: privateOrigin(next.app) } : {}) };
      routes = validated;
    },
    close(): Promise<void> {
      return closing ??= (async () => {
        for (const [request, entry] of targets) { clearTimeout(entry.timer); request.destroy(); }
        await new Promise<void>((resolve, reject) => {
          server.close(error => error ? reject(error) : resolve());
          server.closeAllConnections();
        });
      })();
    },
  };
}
