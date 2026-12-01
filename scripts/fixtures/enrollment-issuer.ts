// Isolated standards implementation under supported Node. Never a deployed issuer.
import { createServer } from 'node:http';
import { createInterface } from 'node:readline';
import * as z from 'zod/v4';
import { Provider, errors } from 'oidc-provider';
import { exportJWK, generateKeyPair } from 'jose';

const input = createInterface({ input: process.stdin }), lines = input[Symbol.asyncIterator]();
const first = await lines.next(); if (first.done) throw new Error('Missing fixture bootstrap');
const config = z.object({ initialToken: z.string(), ownerId: z.string(), ownerSecret: z.string(), connectorTtlSeconds: z.number().int().min(15).max(120).default(120) }).strict().parse(JSON.parse(first.value));
const server = createServer(); let dropNext = false, created = 0;
const watchdog = setTimeout(() => { input.close(); server.closeAllConnections(); server.close(); process.exitCode = 1; }, 180000);
try {
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const address = server.address(); if (!address || typeof address === 'string') throw new Error('Missing issuer address');
  const issuer = `http://127.0.0.1:${address.port}`, pair = await generateKeyPair('RS256', { extractable: true });
  const ownerResource = 'https://management.axbridge.invalid', connectorResource = 'https://connector.axbridge.invalid';
  const provider = new Provider(issuer, {
    scopes: ['openid', 'bridge:manage', 'bridge:access', 'connector:connect'],
    clients: [{ client_id: config.ownerId, client_secret: config.ownerSecret, grant_types: ['client_credentials'], response_types: [], redirect_uris: [],
      token_endpoint_auth_method: 'client_secret_post', scope: 'bridge:manage bridge:access' }],
    cookies: { keys: [crypto.randomUUID()] },
    jwks: { keys: [{ ...await exportJWK(pair.privateKey), kid: 'enrollment-issuer', use: 'sig', alg: 'RS256' }] },
    features: {
      devInteractions: { enabled: false }, clientCredentials: { enabled: true },
      registration: { enabled: true, initialAccessToken: config.initialToken }, registrationManagement: { enabled: true },
      resourceIndicators: { enabled: true, async getResourceServerInfo(_ctx, resource, client) {
        if (client.clientId === config.ownerId && resource === ownerResource) return { scope: 'bridge:manage bridge:access', audience: resource, accessTokenFormat: 'jwt', accessTokenTTL: 300 };
        if (client.clientId !== config.ownerId && resource === connectorResource) return { scope: 'connector:connect', audience: resource, accessTokenFormat: 'jwt', accessTokenTTL: config.connectorTtlSeconds };
        throw new errors.InvalidTarget();
      } },
    },
  });
  const oauth = provider.callback();
  server.on('request', (request, response) => {
    const path = new URL(request.url!, issuer).pathname;
    if (path.startsWith('/__fixture/')) {
      if (request.headers.authorization !== `Bearer ${config.initialToken}`) { response.writeHead(401).end(); return; }
      if (path === '/__fixture/drop-next' && request.method === 'POST') { dropNext = true; response.writeHead(204).end(); return; }
      if (path === '/__fixture/stats' && request.method === 'GET') { response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ created })); return; }
      response.writeHead(404).end(); return;
    }
    if (path === '/reg' && request.method === 'POST') {
      let counted = false;
      // Network-fault boundary after the maintained provider created a client, not a fake OAuth response.
      response.end = new Proxy(response.end, { apply(target, receiver, args) {
        if (!counted && response.statusCode === 201) {
          counted = true; created++;
          if (dropNext) { dropNext = false; response.destroy(); return response; }
        }
        return Reflect.apply(target, receiver, args);
      } });
    }
    oauth(request, response);
  });
  console.log(JSON.stringify({ issuer, pid: process.pid, node: process.version }));
  await lines.next();
} finally {
  clearTimeout(watchdog); input.close();
  if (server.listening) await new Promise<void>((resolve, reject) => { server.close(error => error ? reject(error) : resolve()); server.closeAllConnections(); });
}
