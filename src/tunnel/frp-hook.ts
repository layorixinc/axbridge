import * as z from 'zod/v4';
import type { CredentialLease, CredentialVerifier } from '../identity/credentials';
import type { FrpAdmission, FrpClaim } from './contracts';
import { frpProxyName } from './admission';

export const FRP_HOOK_OPERATIONS = ['Login', 'NewProxy', 'NewUserConn', 'Ping', 'NewWorkConn', 'CloseProxy'] as const;
export type FrpHookOperation = typeof FRP_HOOK_OPERATIONS[number];
export interface FrpHookOptions {
  port: number;
  credentials: CredentialVerifier;
  admission: FrpAdmission;
  maxSessions: number;
  maxProxiesPerSession: number;
  requestTimeoutMs: number;
  /** Bounded operational diagnostics (reason codes and generations only). */
  report?(event: 'heartbeat_denied', fields: { op: string; reason: string; generations: string }): void;
  /** Bounded operational diagnostics for refused logins (reason only; never the presented token). */
  report?(event: 'login_denied', fields: { reason: string }): void;
}
export interface FrpHookServer {
  readonly url: string;
  /** Aggregate diagnostics only; never tokens or callback payloads. */
  decisionCount(operation: FrpHookOperation, accepted: boolean): number;
  close(): Promise<void>;
}

type ConnectorLease = CredentialLease & { readonly use: 'connector' };
interface Session {
  credential: ConnectorLease;
  readonly runId: string;
  readonly epoch: string;
  readonly proxies: Map<string, FrpClaim>;
  readonly revoked: () => void;
}
interface Outcome { accepted: boolean; content?: Record<string, unknown> }
const denied: Outcome = { accepted: false };
const unchanged: Outcome = { accepted: true };
const envelope = z.object({ version: z.literal('0.1.0'), op: z.enum(FRP_HOOK_OPERATIONS), content: z.unknown() }).strict();
const loginSchema = z.object({ privilege_key: z.string().min(1).max(16384), run_id: z.string().max(64).optional() }).passthrough();
const userSchema = z.object({ user: z.string().min(1).max(64), run_id: z.string().min(1).max(64), metas: z.record(z.string(), z.string()) });
const proxySchema = z.object({
  user: userSchema, proxy_name: z.string().min(1).max(256), proxy_type: z.literal('tcp'),
  remote_port: z.number().int().min(1).max(65535), metas: z.record(z.string(), z.string()),
  group: z.string().optional(), group_key: z.string().optional(),
});
const decimal = z.string().regex(/^[1-9]\d*$/).transform(Number).refine(Number.isSafeInteger);
const assignmentSchema = z.object({
  axbridge_bridge_id: z.string(), axbridge_connector_id: z.string().min(1),
  axbridge_revision: decimal, axbridge_generation: decimal,
});
const connectionSchema = z.object({ user: userSchema, proxy_name: z.string(), proxy_type: z.literal('tcp') });
const proofSchema = z.object({ user: userSchema, privilege_key: z.string().min(1).max(16384), run_id: z.string().optional() });
const closeSchema = z.object({ user: userSchema, proxy_name: z.string() });

/** Shape and revocation only; expiry is decided per operation (a retiring proxy may rotate to the successor credential). */
function authentic(credential: CredentialLease | null): credential is ConnectorLease {
  return Boolean(credential && credential.use === 'connector' && credential.credentialId && credential.principal.id
    && credential.capabilities.includes('connector:connect') && credential.bridgeIds.length && !credential.revoked.aborted && Number.isFinite(credential.expiresAt));
}
function live(credential: CredentialLease | null): credential is ConnectorLease {
  return authentic(credential) && credential.expiresAt > Date.now();
}
/** A live frpc rotates its session to the newest credential on every 1 s heartbeat; a session still holding a credential
 * this long past expiry belongs to a process that is gone and must not keep its slot. */
const STALE_SESSION_MS = 60_000;
function stale(credential: CredentialLease): boolean {
  return !authentic(credential) || credential.expiresAt + STALE_SESSION_MS <= Date.now();
}

/** Private native callback listener. It never issues credentials or declares a binding ready. */
export function startFrpHookServer(options: FrpHookOptions): FrpHookServer {
  if (!Number.isInteger(options.port) || options.port < 0 || options.port > 65535) throw new TypeError('Invalid callback port');
  for (const value of [options.maxSessions, options.maxProxiesPerSession, options.requestTimeoutMs]) {
    if (!Number.isSafeInteger(value) || value <= 0 || value > 2_147_483_647) throw new TypeError('Invalid callback limit');
  }
  const sessions = new Map<string, Session>(), byCredential = new Map<string, Session>();
  const counts: Record<FrpHookOperation, { accepted: number; denied: number }> = {
    Login: { accepted: 0, denied: 0 }, NewProxy: { accepted: 0, denied: 0 },
    NewUserConn: { accepted: 0, denied: 0 }, Ping: { accepted: 0, denied: 0 },
    NewWorkConn: { accepted: 0, denied: 0 }, CloseProxy: { accepted: 0, denied: 0 },
  };
  let closed = false, pending = 0;
  const remove = (session: Session) => {
    if (sessions.get(session.runId) === session) sessions.delete(session.runId);
    if (byCredential.get(session.credential.credentialId) === session) byCredential.delete(session.credential.credentialId);
    session.credential.revoked.removeEventListener('abort', session.revoked);
  };
  const lookup = (user: z.infer<typeof userSchema>): Session | undefined => {
    const session = sessions.get(user.run_id);
    if (!session) return;
    if (!authentic(session.credential)) { remove(session); return; }
    if (user.user !== session.runId || user.metas.axbridge_session !== session.epoch) return;
    return session;
  };
  const server = Bun.serve({
    hostname: '127.0.0.1', port: options.port, maxRequestBodySize: 65536, idleTimeout: 5,
    async fetch(request) {
      const url = new URL(request.url);
      if (request.headers.has('origin') || url.hostname !== '127.0.0.1') return Response.json({ reject: true }, { status: 403 });
      if (url.pathname !== '/handler' || request.method !== 'POST') return Response.json({ reject: true }, { status: 404 });
      if (request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json') return Response.json({ reject: true }, { status: 415 });
      if (closed || pending >= options.maxSessions) return Response.json({ reject: true }, { status: 503 });
      pending++;
      let cancelled = false, operation: FrpHookOperation | undefined;
      const guard = () => { if (cancelled || closed || request.signal.aborted) throw new Error('Callback ended'); };
      const expiry = Promise.withResolvers<Outcome>();
      const timer = setTimeout(() => { cancelled = true; expiry.resolve(denied); }, options.requestTimeoutMs);
      const task = (async (): Promise<Outcome> => {
        const parsed = envelope.parse(await request.json());
        guard(); operation = parsed.op;
        if (url.searchParams.get('version') !== parsed.version || url.searchParams.get('op') !== parsed.op) return denied;
        if (parsed.op === 'Login') {
          const content = loginSchema.parse(parsed.content);
          const credential = await options.credentials.verify({ use: 'connector', token: content.privilege_key });
          guard();
          const refuse = (reason: string) => { options.report?.('login_denied', { reason }); return denied; };
          if (!live(credential)) return refuse(credential ? 'presented_expired_or_revoked' : 'presented_invalid');
          for (const session of sessions.values()) if (stale(session.credential)) remove(session);
          const requested = content.run_id ? sessions.get(content.run_id) : undefined;
          // A renewed credential of the same principal may resume its run ID (frpc reconnects after renewal); another principal cannot.
          if (requested && requested.credential.principal.id !== credential.principal.id) return refuse('run_id_mismatch');
          const previous = requested ?? byCredential.get(credential.credentialId);
          if (previous && previous.credential.principal.id !== credential.principal.id) return refuse('principal_mismatch');
          if (!previous && sessions.size >= options.maxSessions) return refuse('too_many_sessions');
          const runId = previous?.runId ?? crypto.randomUUID().replaceAll('-', '');
          if (previous) remove(previous);
          const session: Session = {
            credential, runId, epoch: crypto.randomUUID(), proxies: new Map(), revoked: () => remove(session),
          };
          sessions.set(runId, session); byCredential.set(credential.credentialId, session);
          credential.revoked.addEventListener('abort', session.revoked, { once: true });
          if (!live(credential)) { remove(session); return denied; }
          return { accepted: true, content: { ...content, user: runId, run_id: runId, metas: { axbridge_session: session.epoch } } };
        }
        if (parsed.op === 'NewProxy') {
          const content = proxySchema.parse(parsed.content), metadata = assignmentSchema.parse(content.metas);
          const session = lookup(content.user);
          if (!session || content.group || content.group_key) return denied;
          const claim: FrpClaim = {
            bridgeId: metadata.axbridge_bridge_id, connectorId: metadata.axbridge_connector_id,
            bridgeRevision: metadata.axbridge_revision, generation: metadata.axbridge_generation,
            forwardPort: content.remote_port, proxyType: content.proxy_type,
          };
          if (content.proxy_name !== frpProxyName(claim.bridgeId, claim.generation)
              || !await options.admission.authorize(session.credential, claim)) return denied;
          guard();
          if (lookup(content.user) !== session) return denied;
          for (const [name, old] of session.proxies) if (old.bridgeId === claim.bridgeId && name !== content.proxy_name) session.proxies.delete(name);
          if (!session.proxies.has(content.proxy_name) && session.proxies.size >= options.maxProxiesPerSession) return denied;
          session.proxies.set(content.proxy_name, claim);
          return unchanged;
        }
        if (parsed.op === 'NewUserConn') {
          const content = connectionSchema.parse(parsed.content), session = lookup(content.user);
          const claim = session?.proxies.get(content.proxy_name);
          if (!session || !claim || !await options.admission.authorize(session.credential, claim)) return denied;
          guard();
          return lookup(content.user) === session ? unchanged : denied;
        }
        if (parsed.op === 'Ping' || parsed.op === 'NewWorkConn') {
          const content = proofSchema.parse(parsed.content), session = lookup(content.user);
          const deny = (reason: string, generations: number[] = session ? [...session.proxies.values()].map(c => c.generation) : []) => { options.report?.('heartbeat_denied', { op: parsed.op, reason, generations: generations.join(',') }); return denied; };
          if (!session || (parsed.op === 'NewWorkConn' && content.run_id !== session.runId)) return deny('unknown_session');
          const credential = await options.credentials.verify({ use: 'connector', token: content.privilege_key });
          guard();
          // The credential may rotate to the enrollment successor while a proxy drains; admission decides per claim, the principal never changes.
          const rotating = credential !== null && credential.credentialId !== session.credential.credentialId;
          if (lookup(content.user) !== session) return deny('session_gone');
          if (!live(credential)) return deny(credential ? 'presented_expired_or_revoked' : 'presented_invalid');
          if (credential.principal.id !== session.credential.principal.id) return deny('principal_mismatch');
          if (rotating && session.proxies.size === 0) return deny('rotation_without_proxy');
          for (const claim of session.proxies.values()) {
            if (!await options.admission.authorize(credential, claim)) { if (!rotating) remove(session); return deny(rotating ? 'successor_not_admitted' : 'claim_not_admitted'); }
            guard();
          }
          // byCredential stays with the successor's own session; the retiring session is reachable by run_id only.
          if (rotating && byCredential.get(session.credential.credentialId) === session) byCredential.delete(session.credential.credentialId);
          session.credential.revoked.removeEventListener('abort', session.revoked);
          session.credential = credential;
          credential.revoked.addEventListener('abort', session.revoked, { once: true });
          if (!live(credential)) { remove(session); return deny('presented_expired_or_revoked'); }
          return unchanged;
        }
        const content = closeSchema.parse(parsed.content), session = lookup(content.user);
        if (!session) return denied;
        session.proxies.delete(content.proxy_name);
        return unchanged;
      })().catch(() => denied).finally(() => { pending--; });
      let outcome: Outcome;
      try { outcome = await Promise.race([task, expiry.promise]); }
      finally { clearTimeout(timer); }
      if (operation) counts[operation][outcome.accepted ? 'accepted' : 'denied']++;
      return Response.json(outcome.accepted
        ? { reject: false, unchange: !outcome.content, ...(outcome.content ? { content: outcome.content } : {}) }
        : { reject: true, reject_reason: 'admission denied', unchange: true });
    },
  });
  return {
    url: `http://127.0.0.1:${server.port}/handler`,
    decisionCount(operation, accepted) { return counts[operation][accepted ? 'accepted' : 'denied']; },
    async close() {
      if (closed) return;
      closed = true;
      for (const session of sessions.values()) remove(session);
      await server.stop(true);
    },
  };
}
