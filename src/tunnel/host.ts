import { Database } from 'bun:sqlite';
import * as z from 'zod/v4';
import { join } from 'node:path';
import { unlink } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import type { BridgeCatalog } from '../bridge/ports';
import type { CredentialVerifier } from '../identity/credentials';
import type { NativeAssets, ProcessSupervisor, ManagedProcess } from '../runtime/contracts';
import { privateDirectory, writePrivate, privateSqliteSync } from '../secrets/vault-files';
import { BindingAssignmentSchema } from '../wire/contracts';
import { createBindings } from './bindings';
import { createFrpAdmission, frpProxyName } from './admission';
import { startFrpHookServer, FRP_HOOK_OPERATIONS } from './frp-hook';
import { boundedJson, freePort, portClosed, probeProof, until } from './native-http';

export interface NativeHostOptions {
  directory: string; assets: NativeAssets; supervisor: ProcessSupervisor; bridges: BridgeCatalog; credentials: CredentialVerifier;
  issuer: string; audience: string; controlPort: number; forwardPorts: readonly number[];
  /** Reserved ports of a bridge from the catalog (pool entries not reserved for that bridge are never used for it). */
  portsFor?(bridgeId: string): readonly number[];
  /** Explicit isolated-fixture exception only. Production issuer and published control URL require HTTPS. */
  allowLoopbackHttp?: boolean;
  signal: AbortSignal;
  /** Bounded operational diagnostics (event names and safe fields only; never tokens, bodies or credentials). */
  report?(event: string, fields: Record<string, string | number>): void;
}
export async function startNativeHost(options: NativeHostOptions) {
  const issuer = new URL(options.issuer);
  if (issuer.protocol !== 'https:' && !(options.allowLoopbackHttp && issuer.protocol === 'http:' && issuer.hostname === '127.0.0.1')) throw new TypeError('HTTPS native issuer required');
  if (!Number.isInteger(options.controlPort) || options.controlPort < 1024 || options.controlPort > 65535
      || options.forwardPorts.includes(options.controlPort)) throw new TypeError('Invalid native control port');
  const directory = await privateDirectory(options.directory, false);
  // Separate held lock: generation increments commit in a different database and survive restarts.
  privateSqliteSync(join(directory, 'native-lock.sqlite')); privateSqliteSync(join(directory, 'native-generations.sqlite'));
  const lock = new Database(join(directory, 'native-lock.sqlite'), { create: true, strict: true });
  try { lock.exec('CREATE TABLE IF NOT EXISTS lock (id INTEGER); BEGIN IMMEDIATE'); } catch { lock.close(); throw new Error('Native host already running'); }
  const state = new Database(join(directory, 'native-generations.sqlite'), { create: true, strict: true });
  state.exec('CREATE TABLE IF NOT EXISTS generation (id INTEGER PRIMARY KEY CHECK(id=1), value INTEGER NOT NULL); INSERT OR IGNORE INTO generation VALUES(1,0)');
  let processHandle: ManagedProcess | undefined, hook: ReturnType<typeof startFrpHookServer> | undefined;
  let api: ReturnType<typeof Bun.serve> | undefined, timer: Timer | undefined, sweeping = false, closed = false;
  const configuration = join(directory, `frps-${crypto.randomUUID()}.json`);
  const lifetime = new AbortController();
  const bindings = createBindings({ bridges: options.bridges, ports: options.forwardPorts, portsFor: options.portsFor,
    nextGeneration: () => state.query<{ value: number }, []>('UPDATE generation SET value=value+1 WHERE id=1 RETURNING value').get()!.value,
    withdrawalTimeoutMs: 15_000, retireGraceMs: 130_000, portClosed, report: options.report,
    async nativeOnline(a) {
      const value = await boundedJson(await fetch(`http://127.0.0.1:${adminPort}/api/proxy/tcp/${frpProxyName(a.bridgeId, a.generation)}`, { headers: { authorization: adminAuthorization }, signal: AbortSignal.timeout(1000), redirect: 'error' }));
      return z.object({ name: z.string(), status: z.literal('online'), conf: z.object({ remotePort: z.number() }) }).safeParse(value).success
        && (value as { name: string; conf: { remotePort: number } }).name === frpProxyName(a.bridgeId, a.generation)
        && (value as { conf: { remotePort: number } }).conf.remotePort === a.forwardPort;
    },
    async probe(ticket) {
      const nonce = crypto.randomUUID();
      const value = await boundedJson(await fetch(`http://127.0.0.1:${ticket.assignment.forwardPort}/axbridge-probe/${nonce}`, {
        headers: { authorization: `Bearer ${ticket.secret}` }, signal: AbortSignal.timeout(1000), redirect: 'error',
      }));
      return z.object({ proof: z.literal(probeProof(ticket.secret, nonce)) }).strict().safeParse(value).success;
    },
  });
  const adminPort = await freePort(), adminPassword = randomBytes(32).toString('hex');
  const adminAuthorization = `Basic ${Buffer.from('axbridge:' + adminPassword).toString('base64')}`;
  let closing: Promise<void> | undefined;
  const close = (): Promise<void> => {
    if (closing) return closing;
    closed = true; clearInterval(timer); bindings.invalidateAll(); lifetime.abort();
    options.signal.removeEventListener('abort', aborted);
    closing = (async () => {
      const results = await Promise.allSettled([api?.stop(true), processHandle?.stop(1000), hook?.close()]);
      try { await unlink(configuration); } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e; }
      finally { state.close(); lock.close(); }
      const failures = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
      if (failures.length) throw new AggregateError(failures.map(r => r.reason), 'Native host cleanup failed');
    })();
    return closing;
  };
  const aborted = () => { void close().catch(() => {}); };
  try {
    options.signal.throwIfAborted();
    options.signal.addEventListener('abort', aborted, { once: true });
    hook = startFrpHookServer({ port: 0, credentials: options.credentials, admission: createFrpAdmission({ bridges: options.bridges, reservations: bindings.reservations }), maxSessions: options.forwardPorts.length * 2, maxProxiesPerSession: 1, requestTimeoutMs: 1500, report: options.report });
    const hookUrl = new URL(hook.url);
    await writePrivate(configuration, new TextEncoder().encode(JSON.stringify({ bindAddr: '127.0.0.1', bindPort: options.controlPort,
      proxyBindAddr: '127.0.0.1', transport: { tls: { force: false }, heartbeatTimeout: 5 }, userConnTimeout: 1, maxPortsPerClient: 1,
      allowPorts: options.forwardPorts.map(single => ({ single })), detailedErrorsToClient: false,
      auth: { method: 'oidc', additionalScopes: ['HeartBeats', 'NewWorkConns'], oidc: { issuer: options.issuer, audience: options.audience, skipExpiryCheck: false, skipIssuerCheck: false } },
      webServer: { addr: '127.0.0.1', port: adminPort, user: 'axbridge', password: adminPassword },
      httpPlugins: [{ name: 'axbridge-admission', addr: hookUrl.host, path: '/handler', ops: FRP_HOOK_OPERATIONS }],
      log: { to: 'console', level: 'error', disablePrintColor: true },
    })));
    const executable = await options.assets.resolve('frps');
    if (executable.version !== '0.72.0') throw new Error('Unsupported native frp version');
    processHandle = await options.supervisor.start(executable, ['-c', configuration], async signal => until(async () => {
      try { const r = await boundedJson(await fetch(`http://127.0.0.1:${adminPort}/api/serverinfo`, { headers: { authorization: adminAuthorization }, signal: AbortSignal.timeout(500) })); return z.object({ version: z.literal('0.72.0') }).safeParse(r).success; } catch { return false; }
    }, signal), lifetime.signal, [configuration]);
    await processHandle.ready;
    void processHandle.exited.then(() => { bindings.invalidateAll(); void close().catch(() => {}); });
    const reserveSchema = z.object({ bridgeId: z.string().min(1).max(63) }).strict();
    let pending = 0;
    const control = (path: string, status: number, reason: string, fields: Record<string, string | number> = {}) => {
      if (status < 400 && path !== '/bindings/reserve' && path !== '/bindings/withdraw') return;
      options.report?.('control_' + (status < 400 ? 'ok' : 'rejected'), { path, status, reason, ...fields });
    };
    api = Bun.serve({ hostname: '127.0.0.1', port: 0, maxRequestBodySize: 4096, idleTimeout: 5,
      async fetch(request) {
        const url = new URL(request.url), path = url.pathname;
        const deny = (status: number, reason: string, fields: Record<string, string | number> = {}, body?: Record<string, string>) => { control(path, status, reason, fields); return body ? Response.json(body, { status }) : new Response(null, { status }); };
        if (request.method !== 'POST' || request.headers.has('origin') || request.headers.has('cookie') || url.search || url.hostname !== '127.0.0.1') return deny(403, 'not_a_control_request', { method: request.method });
        if (closed || pending >= 16) return deny(503, closed ? 'closing' : 'busy');
        const authorization = request.headers.get('authorization');
        if (!authorization?.startsWith('Bearer ') || authorization.length > 16391) return deny(401, 'missing_bearer');
        pending++;
        try {
          const credential = await options.credentials.verify({ use: 'connector', token: authorization.slice(7) });
          if (!credential || credential.use !== 'connector' || credential.revoked.aborted || credential.expiresAt <= Date.now()) return deny(401, !credential ? 'credential_unknown' : credential.revoked.aborted ? 'credential_revoked' : 'credential_expired');
          const body = await request.json();
          if (path === '/bindings/reserve') {
            const { bridgeId } = reserveSchema.parse(body), registration = options.bridges.get(bridgeId);
            if (!registration) return deny(403, 'bridge_unknown', { bridgeId });
            if (registration.ownerId !== credential.principal.id || !credential.bridgeIds.includes(bridgeId) || !credential.capabilities.includes('connector:connect')) return deny(403, 'credential_not_for_bridge', { bridgeId });
            if (registration.desiredState !== 'published') return deny(403, 'bridge_unpublished', { bridgeId });
            const assignment = await bindings.provision(registration, credential).catch(() => null);
            if (!assignment) return deny(503, 'no_binding_slot', { bridgeId }, { code: 'binding_unavailable' });
            const ticket = bindings.ticket(assignment, credential.credentialId);
            if (!ticket) return deny(503, 'binding_lost', { bridgeId }, { code: 'binding_lost' });
            const leaseDurationMs = Math.min(2_147_483_647, credential.expiresAt - Date.now());
            if (leaseDurationMs <= 0 || credential.revoked.aborted) return deny(401, 'credential_expired', { bridgeId });
            control(path, 200, 'reserved', { bridgeId, generation: assignment.generation, forwardPort: assignment.forwardPort, leaseDurationMs });
            return Response.json({ ...ticket, leaseDurationMs }, { headers: { 'cache-control': 'no-store' } });
          }
          const assignment = BindingAssignmentSchema.parse(body);
          const registration = options.bridges.get(assignment.bridgeId);
          const scope = { bridgeId: assignment.bridgeId, generation: assignment.generation };
          if (!registration) return deny(403, 'bridge_unknown', scope);
          if (registration.ownerId !== credential.principal.id || !credential.bridgeIds.includes(assignment.bridgeId) || !credential.capabilities.includes('connector:connect')) return deny(403, 'credential_not_for_bridge', scope);
          if (registration.connectorId !== assignment.connectorId) return deny(403, 'connector_replaced', scope);
          if (registration.desiredState !== 'published') return deny(403, 'bridge_unpublished', scope);
          if (!bindings.ticket(assignment, credential.credentialId)) return deny(503, 'binding_lost', scope, { code: 'binding_lost' });
          if (path === '/bindings/status') {
            const ready = await bindings.confirm(assignment);
            return Response.json({ ready }, { headers: { 'cache-control': 'no-store' } });
          }
          if (path === '/bindings/withdraw') { await bindings.withdraw(assignment); control(path, 204, 'withdrawn', scope); return new Response(null, { status: 204 }); }
          return deny(404, 'unknown_control_path');
        } catch (error) { return deny(409, error instanceof SyntaxError ? 'invalid_json' : error instanceof Error && error.name === 'ZodError' ? 'invalid_control_body' : 'control_error'); }
        finally { pending--; }
      },
    });
    timer = setInterval(() => {
      if (sweeping || closed) return; sweeping = true;
      void bindings.sweep().catch(() => bindings.invalidateAll()).finally(() => { sweeping = false; });
    }, 250); timer.unref();
    return { bindings, controlUrl: `http://127.0.0.1:${api.port}`, controlPort: options.controlPort, process: processHandle, close };
  } catch (error) { await close(); throw error; }
}
