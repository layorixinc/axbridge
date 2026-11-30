// Development-only OAuth server. Run under supported Node.js, never publish it.
import { createServer } from 'node:http';
import { createInterface } from 'node:readline';
import { Provider, errors } from 'oidc-provider';
import { exportJWK, generateKeyPair } from 'jose';

type Identity = { id: string; secret: string; resource: string; scope: string };
const input = createInterface({ input: process.stdin });
const lines = input[Symbol.asyncIterator]();
const first = await lines.next();
if (first.done) throw new Error('Missing isolated issuer configuration');
const identities = JSON.parse(first.value) as Identity[];
const server = createServer();
const watchdog = setTimeout(() => { server.closeAllConnections(); server.close(); input.close(); process.exitCode = 1; }, 30_000);
try {
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Missing issuer port');
  const issuer = `http://127.0.0.1:${address.port}`;
  const keys = await generateKeyPair('RS256', { extractable: true });
  const provider = new Provider(issuer, {
    scopes: ['openid', ...identities.map(identity => identity.scope)],
    clients: identities.map(identity => ({ client_id: identity.id, client_secret: identity.secret,
      grant_types: ['client_credentials'], response_types: [], redirect_uris: [],
      token_endpoint_auth_method: 'client_secret_post', scope: identity.scope })),
    jwks: { keys: [{ ...await exportJWK(keys.privateKey), kid: 'compatibility-key', use: 'sig', alg: 'RS256' }] },
    cookies: { keys: [crypto.randomUUID()] },
    features: {
      devInteractions: { enabled: false }, clientCredentials: { enabled: true },
      introspection: { enabled: true }, revocation: { enabled: true },
      resourceIndicators: { enabled: true, async getResourceServerInfo(_ctx, resource, client) {
        const identity = identities.find(identity => identity.id === client.clientId && identity.resource === resource);
        if (!identity) throw new errors.InvalidTarget();
        return { scope: identity.scope, audience: identity.resource,
          accessTokenFormat: identity.id === 'connector-fixture' ? 'jwt' : 'opaque', accessTokenTTL: 120 };
      } },
    },
  });
  server.on('request', provider.callback());
  console.log(JSON.stringify({ issuer, pid: process.pid, runtime: process.version }));
  await lines.next(); // Parent closes its pipe on completion or exit.
} finally {
  clearTimeout(watchdog); input.close();
  if (server.listening) await new Promise<void>((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve()); server.closeAllConnections();
  });
}
