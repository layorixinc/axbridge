import { join } from 'node:path';
import * as z from 'zod/v4';
import type { HostLaunchConfig } from '../config/launch';
import type { SecretStore } from '../secrets/store';
import { openBetterAuthIdentity } from '../identity/better-auth';
import type { CredentialAuthority, CredentialTrust } from '../identity/authority';
import type { CredentialCatalog } from '../identity/records';

const bootstrapRef = 'host:embedded-identity';
const bootstrapSchema = z.object({ secret: z.string().min(32).max(4096), password: z.string().min(12).max(128),
  reviewed: z.string().min(1).max(32768) }).strict();
type Identity = Awaited<ReturnType<typeof openBetterAuthIdentity>>;

export async function openHostIdentity(config: HostLaunchConfig, state: string, vault: SecretStore, initialize: boolean, ownerPassword?: string) {
  const reviewed = JSON.stringify({ origin: config.publicOrigin, email: config.identity.ownerEmail, bridges: config.ownerBridgeIds });
  let bootstrap: z.infer<typeof bootstrapSchema>;
  if (initialize) {
    if (!ownerPassword || await vault.get(bootstrapRef)) throw new Error('Explicit fresh owner initialization required');
    const parsed = bootstrapSchema.safeParse({ secret: crypto.randomUUID() + crypto.randomUUID(), password: ownerPassword, reviewed });
    if (!parsed.success) throw new Error('Invalid owner bootstrap input');
    bootstrap = parsed.data;
  } else {
    try { bootstrap = bootstrapSchema.parse(JSON.parse((await vault.get(bootstrapRef)) ?? 'null')); }
    catch { throw new Error('Embedded owner bootstrap unavailable; external issuer state is not migrated'); }
    if (bootstrap.reviewed !== reviewed) throw new Error('Reviewed owner origin/email/bridge scope changed');
  }
  const issuer = config.publicOrigin + '/auth', resources = new URL(config.publicOrigin); resources.protocol = 'https:';
  const ownerResource = resources.origin + '/resources/owner', connectorResource = resources.origin + '/resources/connector';
  const identity = await openBetterAuthIdentity({ directory: join(state, 'identity'), issuer, ownerResource, connectorResource,
    owner: { email: config.identity.ownerEmail, password: bootstrap.password }, secret: bootstrap.secret,
    vault, initialize, allowLoopbackHttp: config.development, tokenTtlSeconds: config.identity.connectorTtlSeconds });
  try { if (initialize) await vault.set(bootstrapRef, JSON.stringify(bootstrap)); }
  catch (error) { await identity.close(); throw error; }
  const jwksUrl = issuer + '/jwks';
  const trust: CredentialTrust[] = [{ use: 'agent', issuer, audience: ownerResource, jwksUrl, algorithms: ['RS256'] },
    { use: 'connector', issuer, audience: connectorResource, jwksUrl, algorithms: ['RS256'] }];
  return { identity, trust, connectorResource,
    async jwksFetch(url: string, request: RequestInit) {
      if (url !== jwksUrl || request.method !== 'GET') throw new Error('Unapproved local JWKS request');
      return identity.handler(new Request(url, request));
    },
  };
}

/** Only a verified owner session can register new owner JWTs; arbitrary signed bearer tokens cannot self-enroll. */
export async function createOwnerTokenIssuer(identity: Identity, authority: CredentialAuthority, catalog: CredentialCatalog, bridgeIds: readonly string[]) {
  const pinned = await authority.inspectIssuerToken('agent', await identity.ownerAccessToken());
  if (!pinned?.client_id || !['bridge:manage', 'bridge:access'].every(scope => pinned.scope.split(/\s+/).includes(scope)))
    throw new Error('Owner bootstrap issuer evidence rejected');
  return async (headers: Headers) => {
    const accessToken = await identity.ownerSessionAccessToken(headers);
    if (!accessToken) return null;
    const evidence = await authority.inspectIssuerToken('agent', accessToken);
    if (!evidence || evidence.iss !== pinned.iss || evidence.sub !== pinned.sub || evidence.client_id !== pinned.client_id
      || evidence.aud !== pinned.aud || !['bridge:manage', 'bridge:access'].every(scope => evidence.scope.split(/\s+/).includes(scope)))
      throw new Error('Owner issuance identity changed');
    catalog.register({ credentialId: crypto.randomUUID(), issuer: evidence.iss, subject: evidence.sub, tokenId: evidence.jti,
      owner: { issuer: evidence.iss, subject: evidence.sub }, use: 'agent', audience: evidence.aud,
      capabilities: ['bridge:manage', 'bridge:access'], bridgeIds: [...bridgeIds], expiresAt: evidence.exp * 1000 });
    return { access_token: accessToken, token_type: 'Bearer', expires_at: evidence.exp };
  };
}

export function startHostIdentityServer(options: {
  publicOrigin: string; identity: Identity; issue: Awaited<ReturnType<typeof createOwnerTokenIssuer>>; ready: () => boolean;
}) {
  const expectedHost = new URL(options.publicOrigin).host; let active = 0;
  const json = (value: unknown, status = 200) => Response.json(value, { status,
    headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, maxRequestBodySize: 65536, idleTimeout: 10,
    async fetch(request) {
      if (request.headers.get('host') !== expectedHost) return json({ code: 'identity_host_forbidden' }, 403);
      if (active >= 8) return json({ code: 'identity_busy' }, 429);
      active++;
      try {
        const url = new URL(request.url);
        if (url.search) return json({ code: 'query_credentials_not_supported' }, 400);
        if (url.pathname === '/owner/access-token') {
          if (!options.ready()) return json({ code: 'host_starting' }, 503);
          if (request.method !== 'POST' || request.headers.get('origin') !== options.publicOrigin)
            return json({ code: 'owner_origin_forbidden' }, 403);
          if (!request.headers.get('content-type')?.toLowerCase().startsWith('application/json')) return json({ code: 'json_required' }, 415);
          const body = z.object({}).strict().safeParse(await request.json());
          if (!body.success) return json({ code: 'invalid_owner_request' }, 400);
          const result = await options.issue(request.headers);
          return result ? json(result) : json({ code: 'owner_session_required' }, 401);
        }
        // Only this trusted loopback component rebuilds scheme/authority, from configuration rather than forwarding headers.
        return await options.identity.handler(new Request(options.publicOrigin + url.pathname, request));
      } catch (error) { return json({ code: error instanceof SyntaxError ? 'invalid_owner_request' : 'identity_unavailable' }, error instanceof SyntaxError ? 400 : 503); }
      finally { active--; }
    },
  });
  return { url: `http://127.0.0.1:${server.port}`, async close() { await server.stop(true); } };
}
