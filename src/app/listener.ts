import { createServer, type IncomingMessage } from 'node:http';
import { createProxyServer } from 'httpxy';

/** Closed route table to owned loopback components, never a caller-selected proxy target. */
export async function startHostListener(options: {
  publicOrigin: string; port: number; gateway: string; management: string; enrollment: string; bindings: string;
}) {
  const expectedHost = new URL(options.publicOrigin).host;
  const targets = new Map<IncomingMessage, { url: URL; control: boolean; timer: Timer }>();
  const proxy = createProxyServer({ xfwd: false, changeOrigin: false, followRedirects: false });
  for (const value of [options.gateway, options.management, options.enrollment, options.bindings]) {
    const url = new URL(value);
    if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || url.origin !== value) throw new Error('Private owned component origin required');
  }
  proxy.on('proxyReq', (upstream, request) => {
    const target = targets.get(request);
    if (target?.control) upstream.setHeader('host', target.url.host);
  });
  proxy.on('error', (_error, request) => { request?.socket.destroy(); });
  const server = createServer((request, response) => {
    const reject = (status: number) => { response.writeHead(status, { 'cache-control': 'no-store', connection: 'close' }); response.end(); };
    if (request.headers.host !== expectedHost || request.url?.includes('#')) { reject(403); return; }
    const path = (request.url ?? '').split('?')[0]!;
    const gateway = /^\/b\/[a-z0-9-]{1,63}\/mcp(?:\/cancel)?$/.test(path);
    const binding = /^\/bindings\/(reserve|status|withdraw)$/.test(path);
    const management = path === '/bridges' || /^\/bridges\/[a-z0-9-]{1,63}(?:\/publication)?$/.test(path) || /^\/operations\/[a-f0-9-]{36}$/.test(path);
    const enrollment = path === '/enrollments' || /^\/enrollments\/(redeem|[a-f0-9-]{36}(?:\/revoke)?)$/.test(path) || /^\/connectors\/(renew|abandon)$/.test(path);
    if (!gateway && !binding && !management && !enrollment) { reject(404); return; }
    if (targets.size >= 64) { reject(429); return; }
    if (!gateway && request.headers['content-length'] && Number(request.headers['content-length']) > 65536) { reject(413); return; }
    for (const name of Object.keys(request.headers)) if (name.startsWith('x-forwarded-') || name === 'forwarded' || name.startsWith('x-axbridge-actor')) delete request.headers[name];
    const target = new URL(gateway ? options.gateway : binding ? options.bindings : management ? options.management : options.enrollment);
    const timer = setTimeout(() => { request.destroy(); response.destroy(); }, gateway ? 130_000 : 20_000);
    targets.set(request, { url: target, control: binding, timer });
    const dispose = () => { clearTimeout(timer); targets.delete(request); };
    response.once('close', dispose); response.once('finish', dispose);
    void proxy.web(request, response, { target, proxyTimeout: gateway ? 130_000 : 20_000 }).catch(() => { response.destroy(); dispose(); });
  });
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(options.port, '127.0.0.1', resolve); });
  let closing: Promise<void> | undefined;
  return {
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
