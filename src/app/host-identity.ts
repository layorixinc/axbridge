import { join } from 'node:path';
import { bridgeIdFromAppHost } from '../bridge/model';
import { APP_SESSION_PATH, isLocalNext } from '../gateway/app';
import * as z from 'zod/v4';
import type { HostLaunchConfig } from '../config/launch';
import type { SecretStore } from '../secrets/store';
import { openBetterAuthIdentity } from '../identity/better-auth';
import type { CredentialAuthority, CredentialTrust } from '../identity/authority';
import type { CredentialStore } from '../storage/credential-store';
import { bridgePath, isBridgeId } from '../bridge/model';
import { HOSTED_CLIENT_PROFILES, HOSTED_SCOPES, hostedAuthorizationQuery } from '../identity/hosted-contracts';
import { loginPage, consentPage, accessPage, authCss, authJs, authHtml } from '../ui/auth';
import type { OwnerManagement } from './owner-management';
import { managementPage, managementCss, managementJs } from '../ui/management';
import { IdentityGrantError } from '../identity/token-response';
import { credentialPrincipalId, type CredentialRecord } from '../identity/records';
import type { BridgeMembership } from '../bridge/policy';

const bootstrapRef = 'host:embedded-identity';
const bootstrapSchema = z.object({ secret: z.string().min(32).max(4096), password: z.string().min(12).max(128),
  reviewed: z.string().min(1).max(32768) }).strict();
type Identity = Awaited<ReturnType<typeof openBetterAuthIdentity>>;
type OwnerPolicyIdentity = Pick<Identity, 'issuer' | 'ownerSubject' | 'hostedClients' | 'hostedResources'
  | 'isOwnerSession' | 'ownerAccessToken' | 'ownerSessionAccessToken' | 'resetHostedClient' | 'disableHostedClient' | 'createMember'>;

/** One hosted MCP resource for every bridge; which bridges a token reaches is decided per request from the live catalog. */
export const hostedResourceOf = (publicOrigin: string) => publicOrigin + '/mcp';
export async function openHostIdentity(config: HostLaunchConfig, state: string, vault: SecretStore, initialize: boolean, ownerPassword?: string, members?: BridgeMembership & { bridgesOf?(principalId: string): readonly string[] }) {
  const reviewed = JSON.stringify({ origin: config.publicOrigin, email: config.identity.ownerEmail });
  const legacyReviewed = JSON.stringify({ origin: config.publicOrigin, email: config.identity.ownerEmail, bridges: config.ownerBridgeIds });
  let bootstrap: z.infer<typeof bootstrapSchema>;
  if (initialize) {
    if (!ownerPassword || await vault.get(bootstrapRef)) throw new Error('Explicit fresh owner initialization required');
    const parsed = bootstrapSchema.safeParse({ secret: crypto.randomUUID() + crypto.randomUUID(), password: ownerPassword, reviewed });
    if (!parsed.success) throw new Error('Invalid owner bootstrap input');
    bootstrap = parsed.data;
  } else {
    try { bootstrap = bootstrapSchema.parse(JSON.parse((await vault.get(bootstrapRef)) ?? 'null')); }
    catch { throw new Error('Embedded owner bootstrap unavailable; external issuer state is not migrated'); }
    if (bootstrap.reviewed !== reviewed && bootstrap.reviewed !== legacyReviewed) throw new Error('Reviewed owner origin/email changed');
  }
  const issuer = config.publicOrigin + '/auth', resources = new URL(config.publicOrigin); resources.protocol = 'https:';
  const ownerResource = resources.origin + '/resources/owner', connectorResource = resources.origin + '/resources/connector';
  const hostedResource = hostedResourceOf(config.publicOrigin);
  const identity = await openBetterAuthIdentity({ directory: join(state, 'identity'), issuer, ownerResource, connectorResource,
    owner: { email: config.identity.ownerEmail, password: bootstrap.password }, secret: bootstrap.secret,
    vault, initialize, allowLoopbackHttp: config.development, tokenTtlSeconds: config.identity.connectorTtlSeconds,
    hostedResources: [hostedResource], hostedClients: HOSTED_CLIENT_PROFILES,
    hostedTtlSeconds: config.identity.agentTtlSeconds,
    // A member may consent when it is an active member of at least one bridge; per-bridge access is enforced on every request.
    admitSubject: (subject, resource) => resource === hostedResource && Boolean(members?.bridgesOf?.(credentialPrincipalId({ issuer, subject })).length) });
  try { if (initialize) await vault.set(bootstrapRef, JSON.stringify(bootstrap)); }
  catch (error) { await identity.close(); throw error; }
  const jwksUrl = issuer + '/jwks';
  const trust: CredentialTrust[] = [{ use: 'agent', issuer, audience: ownerResource, jwksUrl, algorithms: ['RS256'] },
    { use: 'connector', issuer, audience: connectorResource, jwksUrl, algorithms: ['RS256'] },
    { use: 'agent', issuer, audience: hostedResource, jwksUrl, algorithms: ['RS256'] }];
  return { identity, trust, connectorResource, hostedResource,
    async jwksFetch(url: string, request: RequestInit) {
      if (url !== jwksUrl || request.method !== 'GET') throw new Error('Unapproved local JWKS request');
      return identity.handler(new Request(url, request));
    },
  };
}

/** Only framework-authenticated owner flows can durably promote issuer evidence into bridge policy. */
export async function createHostTokenPolicy(identity: OwnerPolicyIdentity, authority: CredentialAuthority, catalog: CredentialStore, bridges: { get(id: string): unknown; list(ownerId: string): readonly { id: string }[] }) {
  const pinned = await authority.inspectIssuerToken('agent', await identity.ownerAccessToken());
  if (!pinned?.client_id || !['bridge:manage', 'bridge:access'].every(scope => pinned.scope.split(/\s+/).includes(scope)))
    throw new Error('Owner bootstrap issuer evidence rejected');
  const owner = { issuer: pinned.iss, subject: pinned.sub }, ownerPrincipal = credentialPrincipalId(owner);
  const hostedResource = identity.hostedResources[0]!;
  const reviewedBridge = (id: string) => isBridgeId(id) && Boolean(bridges.get(id));
  const mint = async (headers: Headers, previous?: CredentialRecord) => {
    const accessToken = await identity.ownerSessionAccessToken(headers);
    if (!accessToken) return null;
    const evidence = await authority.inspectIssuerToken('agent', accessToken);
    if (!evidence || evidence.iss !== pinned.iss || evidence.sub !== pinned.sub || evidence.client_id !== pinned.client_id
      || evidence.aud !== pinned.aud || !['bridge:manage', 'bridge:access'].every(scope => evidence.scope.split(/\s+/).includes(scope)))
      throw new Error('Owner issuance identity changed');
    if (!await identity.isOwnerSession(headers)) return null;
    if (previous) checkRecord(previous);
    // Owner credentials carry the '*' marker: resolved to the owner's live bridge set on every verification.
    const record = catalog.register({ credentialId: crypto.randomUUID(), issuer: evidence.iss, subject: evidence.sub, tokenId: evidence.jti,
      owner, use: 'agent', audience: evidence.aud, capabilities: ['bridge:manage', 'bridge:access'], bridgeIds: ['*'], expiresAt: evidence.exp * 1000 });
    return { record, grant: { access_token: accessToken, token_type: 'Bearer' as const, expires_at: evidence.exp } };
  };
  type InternalGrant = NonNullable<Awaited<ReturnType<typeof mint>>>;
  let cached: InternalGrant | undefined, pending: Promise<InternalGrant | null> | undefined;
  const checkRecord = (original: CredentialRecord) => {
    const current = catalog.get(original.credentialId);
    if (current?.revokedAt) throw new IdentityGrantError('owner_grant_revoked');
    if (!current || current.issuer !== original.issuer || current.subject !== original.subject || current.tokenId !== original.tokenId
      || current.owner.issuer !== owner.issuer || current.owner.subject !== owner.subject || current.use !== 'agent' || current.audience !== pinned.aud
      || current.expiresAt !== original.expiresAt || current.capabilities.length !== 2
      || !current.capabilities.includes('bridge:manage') || !current.capabilities.includes('bridge:access')
      || current.bridgeIds.length !== 1 || current.bridgeIds[0] !== '*')
      throw new IdentityGrantError('owner_grant_policy_changed');
    return current.expiresAt > Date.now();
  };
  const reviewedClient = (profileId: string) => {
    const client = identity.hostedClients.find(client => client.profileId === profileId);
    if (!client) throw new Error('Unknown reviewed hosted client');
    return client;
  };
  return {
    resources: [hostedResource],
    /** Explicit external issuance remains fresh and independent from the internal console grant. */
    async issue(headers: Headers) { return (await mint(headers))?.grant ?? null; },
    /** Cache the server-only token, never the caller's session authorization decision. */
    async management(headers: Headers) {
      if (!await identity.isOwnerSession(headers)) return null;
      if (cached && checkRecord(cached.record)) return cached.grant;
      if (!pending) pending = mint(headers, cached?.record).then(result => { if (result) cached = result; return result; })
        .finally(() => { pending = undefined; });
      const result = await pending;
      if (!await identity.isOwnerSession(headers)) return null;
      if (!result) return null;
      if (!checkRecord(result.record)) throw new IdentityGrantError('identity_token_unavailable');
      return result.grant;
    },
    async registerHosted(accessToken: string) {
      const evidence = await authority.inspectIssuerToken('agent', accessToken);
      const principal = evidence ? credentialPrincipalId({ issuer: evidence.iss, subject: evidence.sub }) : '';
      const isOwner = Boolean(evidence && evidence.sub === identity.ownerSubject);
      const memberBridges = evidence && !isOwner ? catalog.members.bridgesOf(principal).filter(reviewedBridge) : [];
      if (!evidence?.client_id || evidence.iss !== pinned.iss || (!isOwner && memberBridges.length === 0) || !identity.hostedClients.some(client => client.clientId === evidence.client_id)
        || evidence.aud !== hostedResource || !evidence.scope.split(/\s+/).includes('bridge:access')
        || evidence.scope.split(/\s+/).some(scope => !(HOSTED_SCOPES as readonly string[]).includes(scope))) throw new Error('Hosted issuer evidence rejected');
      // Owner tokens reach the owner's live bridge set ('*'); member tokens are pinned to the bridges they belonged to at authorization. Neither comes from a request header.
      catalog.hosted.register(evidence.client_id, { credentialId: crypto.randomUUID(), issuer: evidence.iss, subject: evidence.sub, tokenId: evidence.jti,
        owner: isOwner ? owner : { issuer: evidence.iss, subject: evidence.sub }, use: 'agent', audience: evidence.aud, capabilities: ['bridge:access'],
        bridgeIds: isOwner ? ['*'] : memberBridges, expiresAt: evidence.exp * 1000 });
    },
    async createMember(headers: Headers, input: { bridgeId: string; email: string; password: string }) {
      if (!reviewedBridge(input.bridgeId)) return null;
      const subject = await identity.createMember(headers, { email: input.email, password: input.password });
      if (!subject) return null;
      const record = catalog.members.add(input.bridgeId, { issuer: identity.issuer, subject }, input.email);
      return { bridgeId: record.bridgeId, principalId: record.principalId, email: record.email };
    },
    async members(headers: Headers) {
      if (!await identity.isOwnerSession(headers)) return null;
      return catalog.members.listAll().map(member => ({ bridgeId: member.bridgeId, principalId: member.principalId, email: member.email, revoked: member.revokedAt !== null }));
    },
    async revokeMember(headers: Headers, input: { bridgeId: string; principalId: string }) {
      if (!await identity.isOwnerSession(headers)) return null;
      if (!isBridgeId(input.bridgeId)) return null;
      for (const credentialId of catalog.members.revoke(input.bridgeId, input.principalId)) authority.revoke(credentialId);
      authority.recheck();
      return { revoked: true };
    },
    ownerPrincipal,
    hasBridge: reviewedBridge,
    bridgeIds: () => bridges.list(ownerPrincipal).map(bridge => bridge.id),
    /** Owner-only API keys: bearer credentials for hosted clients and scripts that cannot run OAuth. The secret is returned once. */
    async issueApiKey(headers: Headers, input: { name: string; bridgeIds: readonly string[]; ttlDays: number }) {
      if (!await identity.isOwnerSession(headers)) return null;
      if (!input.bridgeIds.every(id => id === '*' || reviewedBridge(id))) throw new IdentityGrantError('owner_grant_policy_changed');
      return catalog.apiKeys.issue({ name: input.name, owner, bridgeIds: [...input.bridgeIds], ttlMs: input.ttlDays === 0 ? null : input.ttlDays * 86_400_000 });
    },
    async apiKeys(headers: Headers) {
      if (!await identity.isOwnerSession(headers)) return null;
      return catalog.apiKeys.list(ownerPrincipal);
    },
    async revokeApiKey(headers: Headers, keyId: string) {
      if (!await identity.isOwnerSession(headers)) return null;
      catalog.apiKeys.revoke(ownerPrincipal, keyId); authority.recheck();
      return { revoked: true };
    },
    async clients(headers: Headers) {
      if (!await identity.isOwnerSession(headers)) return null;
      return identity.hostedClients.map(client => ({ ...client, revoked: catalog.hosted.isRevoked(client.clientId) }));
    },
    async revoke(headers: Headers, profileId: string, reset = false) {
      if (!await identity.isOwnerSession(headers)) return null;
      const client = reviewedClient(profileId);
      catalog.hosted.revoke(client.clientId); authority.recheck();
      if (reset) return identity.resetHostedClient(profileId);
      await identity.disableHostedClient(profileId);
      return { revoked: true };
    },
  };
}

export function startHostIdentityServer(options: {
  publicOrigin: string; identity: Identity; policy: Awaited<ReturnType<typeof createHostTokenPolicy>>; ready: () => boolean;
  management?: () => OwnerManagement | undefined;
  /** Present when the host serves app hostnames: decides admission for the signed-in account and mints the one-time grant. */
  appAccess?: { suffix: string; grant(headers: Headers, appHost: string): Promise<'anonymous' | 'forbidden' | { grant: string }> };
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
        const url = new URL(request.url), path = url.pathname === '/token' ? '/auth/oauth2/token' : url.pathname; // root fallback token endpoint (MCP spec) shares the canonical path
        // Clients that skip resource metadata omit the resource indicator (observed: Claude custom connectors). The host has exactly one hosted resource, so default to it; an explicit resource is still validated as before.
        if (request.method === 'GET' && path === '/auth/oauth2/authorize' && !url.searchParams.has('resource')) url.searchParams.set('resource', options.policy.resources[0]!);
        const canonical = new Request(options.publicOrigin + path + url.search, request);
        const queryPaths = ['/auth/oauth2/authorize', '/auth/login', '/auth/consent', '/auth/app', '/authorize'];
        if (url.search && !queryPaths.includes(path)) return json({ code: 'query_credentials_not_supported' }, 400);
        if (['access_token', 'refresh_token', 'client_secret', 'password', 'code_verifier'].some(key => url.searchParams.has(key)))
          return json({ code: 'query_credentials_not_supported' }, 400);
        if (request.method === 'GET' && (path === '/auth/ui.css' || path === '/auth/ui.js'))
          return new Response(path.endsWith('.css') ? authCss : authJs, { headers: { 'content-type': path.endsWith('.css') ? 'text/css' : 'text/javascript', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
        if (request.method === 'GET' && (path === '/owner/ui.css' || path === '/owner/ui.js'))
          return new Response(path.endsWith('.css') ? managementCss : managementJs, { headers: { 'content-type': path.endsWith('.css') ? 'text/css' : 'text/javascript', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
        if (request.method === 'GET' && path === '/') return Response.redirect(options.publicOrigin + '/owner', 303);
        if (request.method === 'GET' && path === '/owner') {
          if (!options.ready()) return json({ code: 'host_starting' }, 503);
          return await options.identity.isOwnerSession(request.headers) ? authHtml(managementPage()) : Response.redirect(options.publicOrigin + '/auth/login', 303);
        }
        if (/^\/owner\/(?:bridges(?:\/[a-z0-9-]{1,63}\/(?:publication|delete))?|(?:operations|requests)\/[a-f0-9-]{36}|enrollments(?:\/[a-f0-9-]{36}(?:\/(?:revoke|extend))?)?)$/.test(path)) {
          const management = options.management?.();
          if (!options.ready() || !management) return json({ code: 'host_starting' }, 503);
          return await management(canonical);
        }
        if (request.method === 'GET' && path === '/auth/login') {
          const returnTo = url.searchParams.get('return_to');
          if (returnTo !== null) return url.searchParams.size === 1 && /^\/auth\/app\?[^#\s]{0,2200}$/.test(returnTo) ? authHtml(loginPage('', returnTo)) : json({ code: 'invalid_return' }, 400);
          const query = hostedAuthorizationQuery(url.searchParams);
          return query === null ? json({ code: 'invalid_authorization' }, 400) : authHtml(loginPage(query));
        }
        if (request.method === 'GET' && path === '/auth/app') {
          // Browser entry to a published app's own UI: the signed-in account is admitted (owner or member) and sent to the app host with a one-time grant.
          const appHost = url.searchParams.get('host') ?? '', next = url.searchParams.get('next') ?? '/';
          if (!options.appAccess || url.searchParams.size > 2 || !bridgeIdFromAppHost(appHost, options.appAccess.suffix) || !isLocalNext(next)) return json({ code: 'invalid_app_request' }, 400);
          if (!options.ready()) return json({ code: 'host_starting' }, 503);
          const outcome = await options.appAccess.grant(request.headers, appHost);
          if (outcome === 'anonymous') return Response.redirect(options.publicOrigin + '/auth/login?return_to=' + encodeURIComponent('/auth/app?host=' + encodeURIComponent(appHost) + '&next=' + encodeURIComponent(next)), 303);
          if (outcome === 'forbidden') return json({ code: 'not_admitted' }, 403);
          return Response.redirect('https://' + appHost + APP_SESSION_PATH + '?grant=' + encodeURIComponent(outcome.grant) + '&next=' + encodeURIComponent(next), 303);
        }
        if (request.method === 'GET' && path === '/auth/consent') {
          if (!options.ready()) return json({ code: 'host_starting' }, 503);
          const consent = await options.identity.consentView(canonical);
          return consent ? authHtml(consentPage(consent)) : json({ code: 'invalid_consent' }, 403);
        }
        if (request.method === 'GET' && path === '/auth/access') {
          const clients = await options.policy.clients(request.headers);
          return clients ? authHtml(accessPage(clients, options.policy.resources, (await options.policy.apiKeys(request.headers)) ?? [], options.policy.bridgeIds())) : Response.redirect(options.publicOrigin + '/auth/login', 303);
        }
        if (request.method === 'GET' && path.startsWith('/.well-known/oauth-protected-resource/')) {
          // Any existing bridge path advertises the host's single hosted resource; unknown or deleted names stay 404.
          const match = /^\/\.well-known\/oauth-protected-resource\/b\/([a-z0-9-]{1,63})\/mcp$/.exec(path);
          return match && options.policy.hasBridge(match[1]!) ? json({ resource: options.policy.resources[0], authorization_servers: [options.identity.issuer],
            scopes_supported: [...HOSTED_SCOPES], bearer_methods_supported: ['header'] }) : json({ code: 'unknown_resource' }, 404);
        }
        if (request.method === 'GET' && ['/.well-known/oauth-authorization-server/auth', '/.well-known/oauth-authorization-server', '/.well-known/openid-configuration'].includes(path))
          return options.identity.handler(new Request(options.identity.issuer + '/.well-known/oauth-authorization-server', request));
        // MCP-spec fallback endpoints at the origin root (used by clients that skip resource metadata): same issuer, same checks.
        if (request.method === 'GET' && path === '/authorize') {
          // A client that skipped resource metadata also omits the resource indicator; the host has exactly one hosted resource, so default to it (the token's audience).
          return Response.redirect(options.identity.issuer + '/oauth2/authorize' + url.search, 302);
        }
        if (path === '/register') return json({ code: 'dynamic_registration_unsupported' }, 404);
        if (path === '/owner/access-token' || /^\/owner\/hosted-clients\/(revoke|reset)$/.test(path)) {
          if (!options.ready()) return json({ code: 'host_starting' }, 503);
          if (request.method !== 'POST' || request.headers.get('origin') !== options.publicOrigin) return json({ code: 'owner_origin_forbidden' }, 403);
          if (!request.headers.get('content-type')?.toLowerCase().startsWith('application/json')) return json({ code: 'json_required' }, 415);
          const raw = await request.json();
          if (path === '/owner/access-token') {
            if (!z.object({}).strict().safeParse(raw).success) return json({ code: 'invalid_owner_request' }, 400);
            const result = await options.policy.issue(request.headers);
            return result ? json(result) : json({ code: 'owner_session_required' }, 401);
          }
          const body = z.object({ profileId: z.string() }).strict().safeParse(raw);
          if (!body.success || !options.identity.hostedClients.some(client => client.profileId === body.data.profileId)) return json({ code: 'invalid_owner_request' }, 400);
          const result = await options.policy.revoke(request.headers, body.data.profileId, path.endsWith('/reset'));
          return result ? json(result) : json({ code: 'owner_session_required' }, 401);
        }
        if (path === '/owner/api-keys' || path === '/owner/api-keys/revoke') {
          if (!options.ready()) return json({ code: 'host_starting' }, 503);
          if (request.method === 'GET' && path === '/owner/api-keys') {
            const keys = await options.policy.apiKeys(request.headers);
            return keys ? json({ version: 1, keys }) : json({ code: 'owner_session_required' }, 401);
          }
          if (request.method !== 'POST' || request.headers.get('origin') !== options.publicOrigin) return json({ code: 'owner_origin_forbidden' }, 403);
          if (!request.headers.get('content-type')?.toLowerCase().startsWith('application/json')) return json({ code: 'json_required' }, 415);
          const raw = await request.json();
          if (path === '/owner/api-keys') {
            const body = z.object({ name: z.string().trim().min(1).max(64), bridgeIds: z.array(z.string().refine(value => value === '*' || isBridgeId(value))).min(1).max(128), ttlDays: z.number().int().min(0).max(365).default(90) }).strict().safeParse(raw);
            if (!body.success) return json({ code: 'invalid_owner_request' }, 400);
            const result = await options.policy.issueApiKey(request.headers, body.data);
            return result ? json({ version: 1, ...result }) : json({ code: 'owner_session_required' }, 401);
          }
          const body = z.object({ keyId: z.string().regex(/^[A-Za-z0-9_-]{16,32}$/) }).strict().safeParse(raw);
          if (!body.success) return json({ code: 'invalid_owner_request' }, 400);
          try { const result = await options.policy.revokeApiKey(request.headers, body.data.keyId); return result ? json(result) : json({ code: 'owner_session_required' }, 401); }
          catch { return json({ code: 'invalid_owner_request' }, 400); }
        }
        if (path === '/owner/members' || path === '/owner/members/revoke') {
          if (!options.ready()) return json({ code: 'host_starting' }, 503);
          if (request.method === 'GET' && path === '/owner/members') {
            const members = await options.policy.members(request.headers);
            return members ? json({ version: 1, members }) : json({ code: 'owner_session_required' }, 401);
          }
          if (request.method !== 'POST' || request.headers.get('origin') !== options.publicOrigin) return json({ code: 'owner_origin_forbidden' }, 403);
          if (!request.headers.get('content-type')?.toLowerCase().startsWith('application/json')) return json({ code: 'json_required' }, 415);
          const raw = await request.json();
          if (path === '/owner/members') {
            const body = z.object({ bridgeId: z.string().refine(isBridgeId), email: z.email().max(254), password: z.string().min(12).max(128) }).strict().safeParse(raw);
            if (!body.success || !options.policy.hasBridge(body.data.bridgeId)) return json({ code: 'invalid_owner_request' }, 400);
            if (!await options.identity.isOwnerSession(request.headers)) return json({ code: 'owner_session_required' }, 401);
            const created = await options.policy.createMember(request.headers, body.data);
            return created ? json(created, 201) : json({ code: 'owner_session_required' }, 401);
          }
          const body = z.object({ bridgeId: z.string().refine(isBridgeId), principalId: z.string().min(1).max(1024) }).strict().safeParse(raw);
          if (!body.success) return json({ code: 'invalid_owner_request' }, 400);
          const result = await options.policy.revokeMember(request.headers, body.data);
          return result ? json(result) : json({ code: 'owner_session_required' }, 401);
        }
        if (path === '/auth/oauth2/consent' && request.method === 'POST') {
          // Consent is admitted only for subjects the reviewed resource policy allows; a direct POST cannot skip the view check.
          const copy = canonical.clone();
          let query: string | null = null;
          try { const raw = await copy.json() as { oauth_query?: unknown }; if (typeof raw.oauth_query === 'string') query = raw.oauth_query; } catch { /* handled below */ }
          if (!query) return json({ code: 'invalid_consent' }, 400);
          const view = new URL(options.publicOrigin + '/auth/consent'); view.searchParams.set('oauth_query', query);
          if (!await options.identity.consentView(new Request(view, { headers: request.headers }))) return json({ code: 'invalid_consent' }, 403);
        }
        const tokenRequest = path === '/auth/oauth2/token' && request.method === 'POST';
        if ((tokenRequest || path === '/auth/oauth2/authorize' || path === '/auth/oauth2/consent') && !options.ready())
          return json({ code: 'host_starting' }, 503);
        const copy = tokenRequest ? canonical.clone() : null;
        const response = await options.identity.handler(canonical);
        if (copy && response.ok) {
          const raw = await copy.text(), grant = request.headers.get('content-type')?.includes('application/json')
            ? (JSON.parse(raw) as { grant_type?: string }).grant_type : new URLSearchParams(raw).get('grant_type');
          if (grant === 'authorization_code' || grant === 'refresh_token') {
            const token = z.object({ access_token: z.string().min(1).max(16384) }).passthrough().parse(await response.clone().json());
            await options.policy.registerHosted(token.access_token);
          } else if (grant !== 'client_credentials') return json({ code: 'unsupported_token_grant' }, 400);
        } else if (copy) void copy.body?.cancel().catch(() => {});
        return response;
      } catch (error) {
        if (error instanceof IdentityGrantError) {
          const response = json({ code: error.code }, error.status);
          if (error.retryAfterSeconds !== undefined) response.headers.set('retry-after', String(error.retryAfterSeconds));
          return response;
        }
        return json({ code: error instanceof SyntaxError ? 'invalid_owner_request' : 'identity_unavailable' }, error instanceof SyntaxError ? 400 : 503);
      }
      finally { active--; }
    },
  });
  return { url: `http://127.0.0.1:${server.port}`, async close() { await server.stop(true); } };
}
