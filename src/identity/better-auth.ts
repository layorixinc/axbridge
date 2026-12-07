import { Database } from 'bun:sqlite';
import { lstat } from 'node:fs/promises';
import { join } from 'node:path';
import * as z from 'zod/v4';
import { betterAuth } from 'better-auth';
import { getMigrations } from 'better-auth/db/migration';
import { jwt } from 'better-auth/plugins';
import { oauthProvider, verifyOAuthQueryParams } from '@better-auth/oauth-provider';
import type { SecretStore } from '../secrets/store';
import { privateDirectory, privatePaths, privateSqliteSync } from '../secrets/vault-files';
import { isCredentialIssuer } from './records';
import { IssuerClientSchema } from '../connector/enrollment-records';
import { IssuerProvisionError, type ConnectorIssuer } from '../connector/issuer';
import { HostedClientProfileSchema, HOSTED_SCOPES, hostedAuthorizationQuery, type HostedClientProfile, type HostedClientInfo, type HostedConsent } from './hosted-contracts';
import { readIdentityToken } from './token-response';
import { createIdentityRateLimitStorage } from './rate-limit';

const configuration = z.object({ directory: z.string().min(1), issuer: z.string().max(2048).refine(isCredentialIssuer),
  secret: z.string().min(32).max(4096), owner: z.object({ email: z.email().max(254), password: z.string().min(12).max(128) }).strict(),
  ownerResource: z.string().max(2048).refine(isCredentialIssuer), connectorResource: z.string().max(2048).refine(isCredentialIssuer),
  tokenTtlSeconds: z.number().int().min(15).max(600).default(120), initialize: z.boolean(), allowLoopbackHttp: z.boolean().default(false),
  hostedResources: z.array(z.string().max(2048).refine(isCredentialIssuer)).max(128).default([]),
  hostedClients: z.array(HostedClientProfileSchema).max(4).default([]),
  hostedTtlSeconds: z.number().int().min(15).max(600).default(600),
}).strict();
const clientSecret = z.object({ clientId: z.string().min(1).max(512), clientSecret: z.string().min(1).max(4096) }).strict();
const cleanupCapability = z.object({ cookie: z.string().min(1).max(16384), clientId: z.string(), ownerId: z.string(), issuer: z.string() }).strict();
const applicationId = 0x41584249; // AXBI: never adopt an unrelated SQLite file.
const settingsRef = 'better-auth:settings', ownerClientRef = 'better-auth:owner-client';

export interface BetterAuthIdentityOptions {
  directory: string; issuer: string; secret: string; owner: { email: string; password: string };
  ownerResource: string; connectorResource: string; vault: SecretStore; initialize: boolean;
  allowLoopbackHttp?: boolean; tokenTtlSeconds?: number;
  hostedResources?: readonly string[]; hostedClients?: readonly HostedClientProfile[];
  hostedTtlSeconds?: number;
  /** Non-owner admission for one hosted resource; absent means owner-only consent. */
  admitSubject?: (subject: string, resource: string) => boolean;
}

/** Trusted in-process composition API. Public HTTP deliberately excludes signup and client administration. */
export async function openBetterAuthIdentity(input: BetterAuthIdentityOptions) {
  const { vault, admitSubject, ...parameters } = input, parsed = configuration.safeParse(parameters);
  if (!parsed.success) throw new TypeError('Invalid embedded identity configuration');
  const options = parsed.data, base = new URL(options.issuer);
  if (options.ownerResource === options.connectorResource || base.pathname === '/' || base.pathname.endsWith('/')
    || (base.protocol !== 'https:' && !(options.allowLoopbackHttp && base.protocol === 'http:' && base.hostname === '127.0.0.1')))
    throw new TypeError('Explicit HTTPS issuer/resources and a non-root issuer path required');
  for (const resource of [options.ownerResource, options.connectorResource])
    if (new URL(resource).protocol !== 'https:') throw new TypeError('HTTPS resource identifiers required');
  const directory = await privateDirectory(options.directory, options.initialize), path = join(directory, 'identity.sqlite');
  if (options.initialize) {
    try { await lstat(path); throw new Error('Identity database already exists'); }
    catch (error) { if (!(error && typeof error === 'object' && 'code' in error && error.code === 'ENOENT')) throw error; }
    if (await vault.get(settingsRef)) throw new Error('Identity vault already initialized');
  } else await privatePaths([path]);
  if (options.initialize) privateSqliteSync(path);
  const database = new Database(path, { create: options.initialize, strict: true });
  let ownerId = '', closed = false, stage = 'configuration';
  const pending = new Set<Promise<unknown>>();
  const settings = JSON.stringify({ issuer: options.issuer, secret: options.secret, ownerEmail: options.owner.email,
    ownerResource: options.ownerResource, connectorResource: options.connectorResource });
  try {
    await privatePaths([path]);
    if (!options.initialize && database.query<{ application_id: number }, []>('PRAGMA application_id').get()?.application_id !== applicationId)
      throw new Error('Unrecognized identity database');
    if (!options.initialize && await vault.get(settingsRef) !== settings) throw new Error('Identity configuration changed');
    const auth = betterAuth({
      database, secret: options.secret, baseURL: options.issuer, basePath: base.pathname,
      trustedOrigins: [base.origin], logger: { disabled: true }, disabledPaths: ['/token'],
      emailAndPassword: { enabled: true, minPasswordLength: 12, maxPasswordLength: 128 },
      session: { expiresIn: 172800, cookieCache: { enabled: false } },
      rateLimit: { enabled: true, storage: 'database', window: 60, max: 60, customStorage: createIdentityRateLimitStorage(database) },
      plugins: [jwt({ disableSettingJwtHeader: true, jwks: { keyPairConfig: { alg: 'RS256' } }, jwt: { issuer: options.issuer } }),
        oauthProvider({ loginPage: base.pathname + '/login', consentPage: base.pathname + '/consent',
          grantTypes: options.hostedResources.length ? ['client_credentials', 'authorization_code', 'refresh_token'] : ['client_credentials'],
          scopes: ['openid', 'bridge:manage', 'bridge:access', 'connector:connect', 'offline_access'],
          resources: [options.ownerResource, options.connectorResource, ...options.hostedResources], enforcePerClientResources: true,
          m2mAccessTokenExpiresIn: 600, accessTokenExpiresIn: options.hostedTtlSeconds, refreshTokenExpiresIn: 1209600,
          scopeExpirations: { 'connector:connect': `${options.tokenTtlSeconds}s` },
          ...(options.hostedResources.length ? { advertisedMetadata: { scopes_supported: [...HOSTED_SCOPES], token_endpoint_auth_methods_supported: ['none', 'client_secret_post'] as ('none' | 'client_secret_post')[] } } : {}),
          allowDynamicClientRegistration: false, allowUnauthenticatedClientRegistration: false,
          clientPrivileges: ({ user }) => Boolean(ownerId && user?.id === ownerId),
          resourcePrivileges: ({ user, action }) => Boolean(ownerId && user?.id === ownerId && action === 'link'),
        })],
    });
    stage = 'schema';
    const migrations = await getMigrations(auth.options);
    if (options.initialize) {
      await migrations.runMigrations();
      database.exec(`PRAGMA application_id=${applicationId}`);
      stage = 'owner-bootstrap';
      await auth.api.signUpEmail({ body: { email: options.owner.email, password: options.owner.password, name: 'Axbridge owner bootstrap' } });
    } else if (migrations.toBeCreated.length || migrations.toBeAdded.length) throw new Error('Identity schema requires an explicit migration');
    const administrativeHeaders = async () => {
      stage = 'owner-login';
      const response = await auth.api.signInEmail({ body: options.owner, asResponse: true });
      if (!response.ok) throw new Error('Identity owner authentication failed');
      const result: unknown = await response.json();
      const account = z.object({ user: z.object({ id: z.string().min(1), email: z.string() }) }).safeParse(result);
      if (!account.success || account.data.user.email !== options.owner.email || (ownerId && ownerId !== account.data.user.id))
        throw new Error('Identity owner mismatch');
      ownerId = account.data.user.id;
      const cookie = response.headers.getSetCookie().map(value => value.split(';')[0]!).join('; ');
      if (!cookie) throw new Error('Identity session unavailable');
      return new Headers({ cookie, origin: base.origin });
    };
    const token = async (client: z.infer<typeof clientSecret>, resource: string, scope: string) => {
      const response = await auth.handler(new Request(options.issuer + '/oauth2/token', { method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({
          grant_type: 'client_credentials', client_id: client.clientId, client_secret: client.clientSecret, resource, scope,
        }) }));
      return readIdentityToken(response);
    };
    const createClient = async (headers: Headers, resource: string, scopes: string[], name: string) => {
      const result = await auth.api.adminCreateOAuthClient({ headers, body: { client_name: name,
        token_endpoint_auth_method: 'client_secret_post', grant_types: ['client_credentials'],
        scope: scopes.join(' '), client_credentials_scopes: scopes, resources: [resource] } });
      const value = clientSecret.safeParse({ clientId: result.client_id, clientSecret: result.client_secret });
      if (!value.success) throw new Error('Invalid private client creation result');
      return value.data;
    };
    const firstSession = await administrativeHeaders();
    stage = 'owner-session';
    if ((await auth.api.getSession({ headers: firstSession }))?.user.id !== ownerId) throw new Error('Owner session verification failed');
    let ownerClient: z.infer<typeof clientSecret>;
    if (options.initialize) {
      stage = 'owner-client';
      ownerClient = await createClient(firstSession, options.ownerResource, ['bridge:manage', 'bridge:access'], 'Axbridge owner machine access');
      await vault.set(ownerClientRef, JSON.stringify(ownerClient));
      await vault.set(settingsRef, settings);
    } else {
      try { ownerClient = clientSecret.parse(JSON.parse((await vault.get(ownerClientRef)) ?? 'null')); }
      catch { throw new Error('Private owner client unavailable'); }
    }
    const hostedClients = new Map<string, HostedClientInfo>();
    const hostedBusy = new Set<string>();
    const profileFor = (id: string) => {
      const profile = options.hostedClients.find(profile => profile.id === id);
      if (!profile) throw new Error('Unknown reviewed hosted client');
      return profile;
    };
    const ensureHostedClient = async (profileId: string, headers: Headers) => {
      const profile = profileFor(profileId), reference = `better-auth:hosted-client:${profileId}`;
      const reviewed = JSON.stringify({ profile, resources: options.hostedResources });
      const saved = await vault.get(reference);
      const prior = saved ? z.object({ clientId: z.string(), reviewed: z.string() }).strict().parse(JSON.parse(saved)) : null;
      // The client identity (profile) is immutable; the resource list may change (the host moved to one shared hosted resource) and is migrated in place.
      const priorReviewed = prior ? z.object({ profile: z.unknown(), resources: z.array(z.string()) }).strict().parse(JSON.parse(prior.reviewed)) : null;
      if (priorReviewed && JSON.stringify(priorReviewed.profile) !== JSON.stringify(profile)) throw new Error('Reviewed hosted client configuration changed');
      const resourcesChanged = Boolean(priorReviewed && JSON.stringify(priorReviewed.resources) !== JSON.stringify(options.hostedResources));
      const inventory = await auth.api.getOAuthClients({ headers });
      if (!inventory) throw new Error('Authenticated client inventory unavailable');
      const name = `Axbridge ${profile.name} OAuth`;
      const candidates = inventory.filter(client => prior ? client.client_id === prior.clientId : client.client_name === name);
      if (candidates.length > 1 || (prior && candidates.length !== 1)) throw new Error('Hosted client recovery is ambiguous');
      const candidate = candidates[0] ?? await auth.api.adminCreateOAuthClient({ headers, body: {
        client_name: name, redirect_uris: [...profile.redirectUris], application_type: profile.applicationType,
        token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'],
        scope: HOSTED_SCOPES.join(' '), resources: [...options.hostedResources], require_pkce: true, skip_consent: false,
      } });
      const actual = z.object({ client_id: z.string(), redirect_uris: z.array(z.string()), token_endpoint_auth_method: z.literal('none'),
        grant_types: z.array(z.string()), scope: z.string() }).passthrough().parse(candidate);
      if (JSON.stringify(actual.redirect_uris) !== JSON.stringify(profile.redirectUris)
        || actual.grant_types.length !== 2 || !['authorization_code', 'refresh_token'].every(grant => actual.grant_types.includes(grant))
        || actual.scope.split(/\s+/).sort().join(' ') !== [...HOSTED_SCOPES].sort().join(' ')) throw new Error('Hosted client policy changed');
      if (resourcesChanged) {
        // Per-client resource links are a join table; the admin link endpoint is idempotent. Links to retired resources are inert (no longer configured).
        for (const identifier of options.hostedResources) await auth.api.adminLinkClientResource({ headers, params: { identifier, client_id: actual.client_id } });
      }
      await vault.set(reference, JSON.stringify({ clientId: actual.client_id, reviewed }));
      const info: HostedClientInfo = Object.freeze({ profileId, name: profile.name, clientId: actual.client_id, redirectUris: [...profile.redirectUris] });
      hostedClients.set(profileId, info);
      return info;
    };
    stage = 'hosted-clients';
    for (const profile of options.hostedClients) await ensureHostedClient(profile.id, firstSession);
    stage = 'session-cleanup';
    await auth.api.signOut({ headers: firstSession });
    async function owned<T>(operation: () => Promise<T>): Promise<T> {
      if (closed) throw new Error('Identity component is closed');
      if (pending.size >= 32) throw new Error('Identity concurrency limit');
      const promise = operation(); pending.add(promise);
      try { return await promise; } finally { pending.delete(promise); }
    }
    const managementUri = options.issuer + '/oauth2/delete-client';
    const connectors: ConnectorIssuer = {
      issuer: options.issuer, resource: options.connectorResource,
      provision(operationId, onRegistered) {
        return owned(async () => {
          if (!z.uuid().safeParse(operationId).success) throw new IssuerProvisionError('rejected');
          let attempted = false;
          try {
            const headers = await administrativeHeaders();
            attempted = true; // A failed create may already have committed; never automatically replay it.
            const client = await createClient(headers, options.connectorResource, ['connector:connect'], `Axbridge connector ${operationId}`);
            const managementRef = `better-auth-client:${operationId}`;
            const receipt = IssuerClientSchema.parse({ issuer: options.issuer, clientId: client.clientId, managementUri, managementRef });
            // Preserve the actual authenticated cleanup capability, not a made-up RFC7592 token.
            onRegistered(receipt);
            await vault.set(managementRef, JSON.stringify({ cookie: headers.get('cookie'), clientId: client.clientId, ownerId, issuer: options.issuer }));
            return { ...receipt, ...client, resource: options.connectorResource, accessToken: await token(client, options.connectorResource, 'connector:connect') };
          } catch { throw new IssuerProvisionError(attempted ? 'indeterminate' : 'rejected'); }
        });
      },
      remove(input) {
        return owned(async () => {
          const receipt = IssuerClientSchema.parse(input);
          if (receipt.issuer !== options.issuer || receipt.managementUri !== managementUri
            || !/^better-auth-client:[a-f0-9-]{36}$/.test(receipt.managementRef)) throw new Error('Unapproved client cleanup destination');
          let capability: z.infer<typeof cleanupCapability>;
          try { capability = cleanupCapability.parse(JSON.parse((await vault.get(receipt.managementRef)) ?? 'null')); }
          catch { throw new Error('Private client cleanup capability unavailable'); }
          if (capability.clientId !== receipt.clientId || capability.ownerId !== ownerId || capability.issuer !== options.issuer)
            throw new Error('Client cleanup ownership mismatch');
          const headers = new Headers({ cookie: capability.cookie, origin: base.origin });
          const session = await auth.api.getSession({ headers });
          if (session?.user.id !== ownerId) throw new Error('Client cleanup authentication expired');
          const existing = await auth.api.getOAuthClients({ headers });
          if (!existing) throw new Error('Authenticated client inventory unavailable');
          if (existing.some(client => client.client_id === receipt.clientId)) await auth.api.deleteOAuthClient({ headers, body: { client_id: receipt.clientId } });
        });
      },
    };
    const reads = new Set([base.pathname + '/jwks', base.pathname + '/.well-known/openid-configuration', base.pathname + '/.well-known/oauth-authorization-server',
      ...(options.hostedResources.length ? [base.pathname + '/oauth2/authorize'] : [])]);
    const writes = new Set([base.pathname + '/oauth2/token', base.pathname + '/oauth2/introspect', base.pathname + '/oauth2/revoke',
      base.pathname + '/sign-in/email', base.pathname + '/sign-out', ...(options.hostedResources.length ? [base.pathname + '/oauth2/consent'] : [])]);
    return {
      issuer: options.issuer, connectors,
      ownerSubject: ownerId,
      get hostedClients(): readonly HostedClientInfo[] { return [...hostedClients.values()]; },
      hostedResources: Object.freeze([...options.hostedResources]),
      isOwnerSession: (headers: Headers) => owned(async () => (await auth.api.getSession({ headers }))?.user.id === ownerId),
      /** Framework subject of any signed-in account (owner or member), or null. Admission to a bridge is decided by the caller. */
      sessionSubject: (headers: Headers) => owned(async () => (await auth.api.getSession({ headers }))?.user.id ?? null),
      /** Owner-only member creation; public sign-up stays disabled. Returns the framework subject, never a session. */
      createMember: (headers: Headers, member: { email: string; password: string }) => owned(async () => {
        if ((await auth.api.getSession({ headers }))?.user.id !== ownerId) return null;
        const account = z.object({ email: z.email().max(254), password: z.string().min(12).max(128) }).strict().parse(member);
        const created = await auth.api.signUpEmail({ body: { ...account, name: 'Axbridge member' } });
        const parsedUser = z.object({ user: z.object({ id: z.string().min(1) }) }).safeParse(created);
        if (!parsedUser.success) throw new Error('Member creation result rejected');
        return parsedUser.data.user.id;
      }),
      consentView: (request: Request): Promise<HostedConsent | null> => owned(async () => {
        const subject = (await auth.api.getSession({ headers: request.headers }))?.user.id;
        if (!subject) return null;
        const admitted = (resource: string) => subject === ownerId || Boolean(admitSubject?.(subject, resource));
        const continuation = hostedAuthorizationQuery(new URL(request.url).searchParams);
        if (continuation === null) return null;
        const params = new URLSearchParams(continuation), signed = new Set(['sig', 'ba_param', ...params.getAll('ba_param')]);
        const query = new URLSearchParams([...params].filter(([key]) => signed.has(key))).toString();
        if (!await verifyOAuthQueryParams(query, (await auth.$context).secret)) return null;
        const verified = new URLSearchParams(query), client = [...hostedClients.values()].find(client => client.clientId === verified.get('client_id'));
        const resource = verified.get('resource'), redirectUri = verified.get('redirect_uri'), scopes = (verified.get('scope') ?? '').split(/\s+/).filter(Boolean);
        if (!client || !resource || !options.hostedResources.includes(resource) || !admitted(resource) || !redirectUri || !client.redirectUris.includes(redirectUri)
          || !scopes.includes('bridge:access') || scopes.some(scope => !(HOSTED_SCOPES as readonly string[]).includes(scope))) return null;
        await auth.api.getOAuthClientPublic({ headers: request.headers, query: { client_id: client.clientId } });
        return { query, clientName: client.name, resource, redirectUri, scopes };
      }),
      disableHostedClient: (profileId: string) => owned(async () => {
        const info = hostedClients.get(profileId); if (!info) throw new Error('Unknown reviewed hosted client');
        await auth.api.adminUpdateOAuthClient({ headers: await administrativeHeaders(), body: { client_id: info.clientId, update: { disabled: true } } });
      }),
      resetHostedClient: (profileId: string) => owned(async () => {
        profileFor(profileId);
        if (hostedBusy.has(profileId)) throw new Error('Hosted client update in progress');
        hostedBusy.add(profileId);
        try {
          const info = hostedClients.get(profileId), headers = await administrativeHeaders();
          const inventory = await auth.api.getOAuthClients({ headers });
          if (!inventory) throw new Error('Authenticated client inventory unavailable');
          if (info && inventory.some(client => client.client_id === info.clientId)) await auth.api.deleteOAuthClient({ headers, body: { client_id: info.clientId } });
          await vault.delete(`better-auth:hosted-client:${profileId}`);
          return await ensureHostedClient(profileId, headers);
        } finally { hostedBusy.delete(profileId); }
      }),
      ownerAccessToken: () => owned(() => token(ownerClient, options.ownerResource, 'bridge:manage bridge:access')),
      ownerSessionAccessToken: (headers: Headers) => owned(async () => {
        const session = await auth.api.getSession({ headers });
        if (session?.user.id !== ownerId) return null;
        return token(ownerClient, options.ownerResource, 'bridge:manage bridge:access');
      }),
      async handler(request: Request): Promise<Response> {
        const url = new URL(request.url);
        if (closed) return new Response(null, { status: 503 });
        if (url.origin !== base.origin) return new Response(null, { status: 403 });
        if (!(request.method === 'GET' && reads.has(url.pathname)) && !(request.method === 'POST' && writes.has(url.pathname)))
          return new Response(null, { status: 404 });
        if (pending.size >= 32) return new Response(null, { status: 429 });
        try {
          return await owned(async () => {
            const headers = new Headers(request.headers);
            for (const name of [...headers.keys()]) if (name === 'forwarded' || name.startsWith('x-forwarded-') || name.startsWith('x-axbridge-actor')) headers.delete(name);
            let body: Uint8Array<ArrayBuffer> | undefined;
            if (request.body) {
              const reader = request.body.getReader(), buffer = new Uint8Array(65536); let offset = 0, expired = false;
              const deadline = setTimeout(() => { expired = true; void reader.cancel().catch(() => {}); }, 5000);
              try { while (true) { const chunk = await reader.read(); if (expired) return new Response(null, { status: 408 });
                if (chunk.done) break;
                if (offset + chunk.value.byteLength > buffer.length) return new Response(null, { status: 413 });
                buffer.set(chunk.value, offset); offset += chunk.value.byteLength;
              } } finally { clearTimeout(deadline); await reader.cancel(); }
              body = buffer.subarray(0, offset);
            }
            return auth.handler(new Request(request.url, { method: request.method, headers, body }));
          });
        } catch { return new Response(null, { status: 503 }); }
      },
      async close() { if (closed) return; closed = true; await Promise.allSettled([...pending]); database.close(true); },
    };
  } catch (error) {
    database.close(true);
    const details = error && typeof error === 'object' && 'body' in error ? error.body : undefined;
    const code = details && typeof details === 'object' && 'code' in details && typeof details.code === 'string'
      && /^[A-Z_]{1,80}$/.test(details.code) ? details.code : 'unspecified';
    const status = error && typeof error === 'object' && 'statusCode' in error && typeof error.statusCode === 'number' ? error.statusCode : 0;
    throw new Error(`Embedded identity initialization failed (${stage}; ${error instanceof Error ? error.name : 'unknown'}; ${status}; ${code})`);
  }
}
