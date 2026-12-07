import { randomBytes } from 'node:crypto';

export interface AppSession { readonly principalId: string; readonly bridgeId: string; readonly appHost: string; readonly expiresAt: number }
export interface AppSessions {
  /** One-time, short-lived, bound to principal, bridge and app host. Minted only after the public origin admitted the principal. */
  grant(input: { principalId: string; bridgeId: string; appHost: string }): string;
  /** Consumes a grant for exactly the app host it was minted for; returns the cookie token. */
  redeem(grant: string, appHost: string): string | null;
  lookup(token: string): AppSession | null;
  revoke(token: string): void;
  revokePrincipal(principalId: string): void;
  revokeBridge(bridgeId: string): void;
}

const MAX_ENTRIES = 4096;
/** In-process browser sessions for app hosts: a host restart logs every app tab out, which is the intended fail-closed behaviour. */
export function createAppSessions(options: { grantTtlMs: number; sessionTtlMs: number }): AppSessions {
  const grants = new Map<string, AppSession>(), sessions = new Map<string, AppSession>();
  const token = () => randomBytes(32).toString('base64url');
  const sweep = (map: Map<string, AppSession>) => { const now = Date.now(); for (const [key, value] of map) if (value.expiresAt <= now) map.delete(key); };
  const bounded = (map: Map<string, AppSession>) => { sweep(map); if (map.size >= MAX_ENTRIES) throw new Error('Too many app sessions'); };
  return {
    grant(input) {
      bounded(grants);
      const value = token();
      grants.set(value, { ...input, expiresAt: Date.now() + options.grantTtlMs });
      return value;
    },
    redeem(grant, appHost) {
      const entry = grants.get(grant);
      if (!entry) return null;
      grants.delete(grant);
      if (entry.expiresAt <= Date.now() || entry.appHost !== appHost) return null;
      bounded(sessions);
      const value = token();
      sessions.set(value, { ...entry, expiresAt: Date.now() + options.sessionTtlMs });
      return value;
    },
    lookup(value) {
      const entry = sessions.get(value);
      if (!entry) return null;
      if (entry.expiresAt <= Date.now()) { sessions.delete(value); return null; }
      return entry;
    },
    revoke(value) { sessions.delete(value); },
    revokePrincipal(principalId) { for (const [key, entry] of sessions) if (entry.principalId === principalId) sessions.delete(key); for (const [key, entry] of grants) if (entry.principalId === principalId) grants.delete(key); },
    revokeBridge(bridgeId) { for (const [key, entry] of sessions) if (entry.bridgeId === bridgeId) sessions.delete(key); for (const [key, entry] of grants) if (entry.bridgeId === bridgeId) grants.delete(key); },
  };
}
