import * as z from 'zod/v4';
import { createRemoteJWKSet, customFetch, decodeJwt, jwtVerify } from 'jose';
import type { CredentialLease, CredentialVerifier, PresentedCredential } from './credentials';
import { credentialPrincipalId, isCredentialIssuer, type CredentialCatalog, type CredentialRecord } from './records';

const ruleSchema = z.object({ use: z.enum(['agent', 'connector']), issuer: z.string().max(2048).refine(isCredentialIssuer),
  audience: z.string().min(1).max(2048), jwksUrl: z.string().max(2048).refine(isCredentialIssuer),
  algorithms: z.array(z.enum(['RS256', 'PS256', 'ES256', 'EdDSA'])).min(1).max(4) }).strict();
export type CredentialTrust = z.infer<typeof ruleSchema>;
export interface CredentialAuthorityOptions {
  readonly store: CredentialCatalog;
  readonly trust: readonly CredentialTrust[];
  /** Only literal loopback HTTP fixtures; never inferred from a token or request. */
  readonly allowLoopbackHttp?: boolean;
  readonly sweepIntervalMs?: number;
  readonly maxLeases?: number;
  readonly maxPendingVerifications?: number;
  /** Trusted composition only; destinations remain pinned and responses retain every JWKS bound. */
  readonly jwksFetch?: (url: string, request: RequestInit) => Promise<Response>;
  /** Resolves '*'-scoped agent credentials to the principal's live bridge set on every verification (bridge catalog, never a cache). */
  readonly ownerBridges?: (principalId: string) => readonly string[];
  /** Host-minted API keys (`axk_<id>.<secret>`) are authenticated by the store before any JWT path; absent means keys are not accepted. */
  readonly keyIssuer?: string;
}
export interface CredentialAuthority extends CredentialVerifier {
  /** Issuer evidence only; callers must still enforce a durable reviewed registration. */
  inspectIssuerToken(use: 'agent' | 'connector', token: string): Promise<VerifiedIssuerToken | null>;
  revoke(credentialId: string): CredentialRecord | null;
  /** Apply durable revocations to live leases synchronously before owner acknowledgement. */
  recheck(): void;
  close(): void;
}
const claimsSchema = z.object({ iss: z.string(), sub: z.string().min(1).max(512), jti: z.string().min(1).max(256),
  aud: z.union([z.string(), z.array(z.string()).length(1)]), iat: z.number().int().nonnegative(),
  exp: z.number().int().positive(), scope: z.string().min(1).max(4096), client_id: z.string().min(1).max(512).optional() });
export interface VerifiedIssuerToken {
  readonly use: 'agent' | 'connector'; readonly iss: string; readonly sub: string; readonly jti: string;
  readonly aud: string; readonly iat: number; readonly exp: number; readonly scope: string; readonly client_id?: string;
}

function limit(value: number, maximum: number) {
  if (!Number.isSafeInteger(value) || value <= 0 || value > maximum) throw new TypeError('Invalid credential authority limit');
  return value;
}
async function boundedJwks(url: string, request: { headers: Headers; method: 'GET'; signal: AbortSignal }, shutdown: AbortSignal,
  transport: (url: string, request: RequestInit) => Promise<Response> = fetch) {
  const response = await transport(url, { ...request, redirect: 'error', signal: AbortSignal.any([request.signal, shutdown]) });
  if (response.status !== 200 || !response.body) { await response.body?.cancel(); throw new Error('JWKS unavailable'); }
  const reader = response.body.getReader(), bytes = new Uint8Array(65536);
  let offset = 0;
  try {
    while (true) {
      const chunk = await reader.read(); if (chunk.done) break;
      if (offset + chunk.value.length > bytes.length) throw new Error('JWKS exceeds size limit');
      bytes.set(chunk.value, offset); offset += chunk.value.length;
    }
    const parsed = z.object({ keys: z.array(z.record(z.string(), z.unknown())).min(1).max(64) }).safeParse(JSON.parse(new TextDecoder().decode(bytes.subarray(0, offset))));
    if (!parsed.success) throw new Error('Invalid JWKS');
    return new Response(bytes.subarray(0, offset), { headers: { 'content-type': 'application/json' } });
  } finally { await reader.cancel(); }
}

/** Verifies issuer evidence AND current host policy. It never issues credentials or grants anonymous access. */
export function createCredentialAuthority(options: CredentialAuthorityOptions): CredentialAuthority {
  const rules = z.array(ruleSchema).min(1).max(130).parse(options.trust);
  const identities = new Set<string>(), audiences = new Set<string>();
  const shutdown = new AbortController();
  for (const rule of rules) {
    const identity = JSON.stringify([rule.use, rule.issuer, rule.audience]), audience = JSON.stringify([rule.issuer, rule.audience]);
    if (identities.has(identity) || audiences.has(audience)) throw new TypeError('Ambiguous credential trust purpose/audience');
    identities.add(identity); audiences.add(audience);
    for (const value of [rule.issuer, rule.jwksUrl]) if (new URL(value).protocol !== 'https:' && options.allowLoopbackHttp !== true) throw new TypeError('Credential trust requires HTTPS');
  }
  const sweepInterval = limit(options.sweepIntervalMs ?? 500, 60_000);
  const maxLeases = limit(options.maxLeases ?? 1024, 65536);
  const maxPending = limit(options.maxPendingVerifications ?? 32, 1024);
  const resolvers = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
  for (const rule of rules) if (!resolvers.has(rule.jwksUrl)) {
    const url = new URL(rule.jwksUrl);
    resolvers.set(rule.jwksUrl, createRemoteJWKSet(url, { timeoutDuration: 2000, cooldownDuration: 5000, cacheMaxAge: 60_000,
      [customFetch]: (requested, request) => {
        if (requested !== url.href) throw new Error('Unapproved JWKS destination');
        return boundedJwks(requested, request, shutdown.signal, options.jwksFetch);
      },
    }));
  }
  const groups = new Map<string, Map<number, AbortController>>();
  let closed = false, pending = 0, leaseCount = 0;
  function invalidate(credentialId: string) {
    const group = groups.get(credentialId); if (!group) return;
    groups.delete(credentialId); leaseCount -= group.size;
    for (const controller of group.values()) controller.abort();
  }
  function invalidateAll() { for (const credentialId of groups.keys()) invalidate(credentialId); }
  /** Expiry is a time fact every consumer checks itself (some grant retiring bindings a bounded grace); only revocation or loss of the record aborts a lease. */
  const EXPIRED_RETENTION_MS = 5 * 60_000;
  function recheck() {
    try {
      const now = Date.now();
      for (const [credentialId, group] of groups) {
        const record = options.store.get(credentialId);
        if (!record || record.revokedAt !== null) { invalidate(credentialId); continue; }
        for (const [expiresAt] of group) if (expiresAt + EXPIRED_RETENTION_MS <= now) { group.delete(expiresAt); leaseCount--; }
        if (!group.size) groups.delete(credentialId);
      }
    } catch (error) { invalidateAll(); throw error; }
  }
  const timer = setInterval(() => { try { recheck(); } catch { /* Leases were invalidated; timer stays alive for recovery. */ } }, sweepInterval);
  timer.unref();
  async function inspectIssuerToken(use: 'agent' | 'connector', token: string): Promise<VerifiedIssuerToken | null> {
    if (closed || pending >= maxPending || typeof token !== 'string' || !token || token.length > 16384) return null;
    pending++;
    try {
      // Unverified issuer/audience only select an exact pinned rule, never a destination or permission.
      const untrusted = decodeJwt(token), aud = typeof untrusted.aud === 'string' ? untrusted.aud
        : Array.isArray(untrusted.aud) && untrusted.aud.length === 1 ? untrusted.aud[0] : undefined;
      const rule = rules.find(rule => rule.use === use && rule.issuer === untrusted.iss && rule.audience === aud);
      if (!rule) return null;
      const verified = await jwtVerify(token, resolvers.get(rule.jwksUrl)!, { issuer: rule.issuer, audience: rule.audience,
        algorithms: rule.algorithms, typ: 'at+jwt',
        requiredClaims: ['sub', 'jti', 'iat', 'exp', 'scope'], clockTolerance: 0 });
      const parsed = claimsSchema.safeParse(verified.payload); if (!parsed.success || closed) return null;
      const claims = parsed.data, audience = typeof claims.aud === 'string' ? claims.aud : claims.aud[0]!;
      if (audience !== rule.audience || claims.iat > Math.floor(Date.now() / 1000) || claims.exp <= claims.iat) return null;
      return Object.freeze({ ...claims, aud: audience, use });
    } catch { return null; } finally { pending--; }
  }
  return {
    inspectIssuerToken,
    recheck,
    async verify(presented: PresentedCredential): Promise<CredentialLease | null> {
      if (closed || presented.use === 'browser') return null;
      let token: string;
      if (presented.use === 'agent') {
        if (typeof presented.authorization !== 'string') return null;
        const match = /^Bearer ([^\s]+)$/i.exec(presented.authorization); if (!match) return null; token = match[1]!;
      } else token = presented.token;
      let record: CredentialRecord | null, audience: string, tokenExp: number, scopes: Set<string>;
      const key = /^axk_([A-Za-z0-9_-]{16,32})\.([A-Za-z0-9_-]{16,256})$/.exec(token);
      if (key) {
        if (presented.use !== 'agent' || !options.keyIssuer || !('apiKeys' in options.store)) return null;
        try { record = (options.store as { apiKeys: { authenticate(id: string, secret: string): CredentialRecord | null } }).apiKeys.authenticate(key[1]!, key[2]!); }
        catch (error) { invalidateAll(); throw error; }
        if (!record || record.issuer !== options.keyIssuer) return null;
        audience = record.audience; tokenExp = Math.ceil(record.expiresAt / 1000); scopes = new Set(record.capabilities);
      } else {
        const claims = await inspectIssuerToken(presented.use, token);
        if (!claims || closed) return null;
        // This read deliberately happens after every asynchronous signature/key operation.
        try { record = options.store.lookup(claims.iss, claims.sub, claims.jti); }
        catch (error) { invalidateAll(); throw error; }
        if (!record) return null;
        audience = claims.aud; tokenExp = claims.exp; scopes = new Set(claims.scope.split(/\s+/));
      }
        if (record.revokedAt !== null) { invalidate(record.credentialId); return null; }
        if (record.use !== presented.use) return null;
        if (record.audience !== audience) return null;
        const expiresAt = Math.min(record.expiresAt, tokenExp * 1000), now = Date.now();
        if (!Number.isSafeInteger(expiresAt) || expiresAt <= now) return null;
        const capabilities = record.capabilities.filter(capability => scopes.has(capability));
        if (!capabilities.length) return null;
        let group = groups.get(record.credentialId), controller = group?.get(expiresAt);
        if (!controller) {
          if (leaseCount >= maxLeases) return null;
          controller = new AbortController();
          if (!group) { group = new Map(); groups.set(record.credentialId, group); }
          group.set(expiresAt, controller); leaseCount++;
        }
        const bridgeIds = record.bridgeIds.includes('*') ? (options.ownerBridges?.(credentialPrincipalId(record.owner)) ?? []) : [...record.bridgeIds];
        return { credentialId: record.credentialId, principal: { id: credentialPrincipalId(record.owner) }, use: record.use,
          capabilities, bridgeIds, expiresAt, revoked: controller.signal };
    },
    revoke(credentialId) {
      if (closed) throw new Error('Credential authority is closed');
      try { const record = options.store.revoke(credentialId); invalidate(credentialId); return record; }
      catch (error) { invalidateAll(); throw error; }
    },
    close() { if (!closed) { closed = true; clearInterval(timer); shutdown.abort(); invalidateAll(); } },
  };
}
