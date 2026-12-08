import { createServer } from 'node:http';
import { join } from 'node:path';
import { rename, unlink } from 'node:fs/promises';
import { timingSafeEqual } from 'node:crypto';
import * as z from 'zod/v4';
import type { ConnectorSession } from '../app/connector';
import type { ConnectorStore } from '../storage/contracts';
import type { NativeAssets, ProcessSupervisor, ManagedProcess } from '../runtime/contracts';
import { privateDirectory, writePrivate } from '../secrets/vault-files';
import { BindingAssignmentSchema, ConnectorCredentialSchema } from '../wire/contracts';
import { ConnectorConfigSchema } from '../config/connector';
import { createBridgeProxy } from '../transport/bridge-proxy';
import { createAppRelay } from './app-relay';
import { frpProxyName } from '../tunnel/admission';
import { probeProof, until } from '../tunnel/native-http';
import { ConnectorFailure, connectorFailure, connectorJson, fetchConnector, type ConnectorFailurePhase } from './failure';

export interface NativeConnectorOptions {
  store: ConnectorStore; assets: NativeAssets; supervisor: ProcessSupervisor; directory: string;
  /** Trusted composition inputs, never destinations selected by remote callers. */
  controlOrigin: string; tunnelOrigin: string; allowLoopbackHttp?: boolean; signal: AbortSignal;
  /** Composition-owned reviewed adapter; never a wire destination or persisted consent replacement. */
  publication?: { endpoint: string; authorization: string };
  /** Operator-approved loopback origin of the app's own web UI, reached only by host requests marked as app routes. */
  app?: { origin: string };
}
function origin(value: string, allow: boolean) {
  const url = new URL(value);
  if (url.origin !== value || url.username || url.password || (url.protocol !== 'https:' && !(allow && url.protocol === 'http:' && url.hostname === '127.0.0.1'))) throw new TypeError('HTTPS connector origin required');
  return url;
}
export async function connectNativeConnector(options: NativeConnectorOptions): Promise<ConnectorSession> {
  const control = origin(options.controlOrigin, options.allowLoopbackHttp ?? false), tunnel = origin(options.tunnelOrigin, options.allowLoopbackHttp ?? false);
  const configuration = ConnectorConfigSchema.parse(await options.store.read());
  const credential = ConnectorCredentialSchema.parse(await options.store.readCredential());
  const directory = await privateDirectory(options.directory, false), lifetime = new AbortController();
  const post = async (path: string, body: unknown, phase: ConnectorFailurePhase) => fetchConnector(control.origin + path, {
    method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${credential.accessToken}` }, body: JSON.stringify(body),
    redirect: 'error', signal: AbortSignal.any([options.signal, lifetime.signal, AbortSignal.timeout(20_000)]),
  }, phase, options.signal);
  options.signal.throwIfAborted();
  const reservationStarted = performance.now();
  const parsed = z.object({ assignment: BindingAssignmentSchema.omit({ version: true }), secret: z.string().regex(/^[a-f0-9]{64}$/),
    leaseDurationMs: z.number().int().positive().max(2_147_483_647) }).strict().safeParse(await connectorJson(await post('/bindings/reserve', { bridgeId: configuration.bridgeId }, 'reserve'), 'reserve'));
  if (!parsed.success) throw new ConnectorFailure('invalid_control_response', 'reserve');
  const ticket = parsed.data;
  const expiresAtMonotonicMs = reservationStarted + ticket.leaseDurationMs;
  if (expiresAtMonotonicMs <= performance.now()) throw new ConnectorFailure('credential_expired', 'credential');
  const assignment = ticket.assignment;
  if (assignment.bridgeId !== configuration.bridgeId || assignment.connectorId !== configuration.connectorId) throw new ConnectorFailure('invalid_control_response', 'reserve');
  let native: ManagedProcess | undefined, stopped: Promise<void> | undefined, monitor: Timer | undefined, checking = false;
  const closed = Promise.withResolvers<ConnectorFailure>();
  const tokenFile = join(directory, `frpc-${crypto.randomUUID()}.jwt`), configFile = join(directory, `frpc-${crypto.randomUUID()}.json`);
  const target = new URL(options.publication?.endpoint ?? configuration.localEndpoint); if (target.hostname === 'localhost') target.hostname = '127.0.0.1';
  if (options.publication && (!['127.0.0.1', '[::1]'].includes(target.hostname) || target.protocol !== 'http:'
    || !target.port || target.username || target.password || target.search || target.hash || !/^Bearer [A-Za-z0-9_-]+$/.test(options.publication.authorization)))
    throw new ConnectorFailure('operation_failed', 'native');
  const relay = createBridgeProxy({ publicOrigin: configuration.hostOrigin, publicPath: '/mcp', upstream: target.href,
    maxConcurrent: 32, maxBodyBytes: 1_048_576, maxDurationMs: 120_000,
    authorize: async request => ({ credentialId: credential.credentialId, revoked: lifetime.signal,
      // The host gateway already admitted this exchange; credential expiry ends the session (after drain), not individual in-flight requests.
      expiresAt: Date.now() + 120_000,
      // The only peer is the authenticated host gateway; its principal assertion is forwarded to the reviewed publication.
      ...(typeof request.headers['x-axbridge-principal'] === 'string' ? { principalId: request.headers['x-axbridge-principal'] } : {}),
      ...(typeof request.headers['x-axbridge-app-view'] === 'string' ? { appView: request.headers['x-axbridge-app-view'] } : {}) }),
    ...(options.publication ? { upstreamAuthorization: options.publication.authorization } : {}),
  });
  const appRelay = options.app ? createAppRelay({ origin: options.app.origin }) : undefined;
  const authorized = (value: string | undefined) => {
    const expected = Buffer.from(`Bearer ${ticket.secret}`), actual = Buffer.from(value ?? '');
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  };
  const server = createServer((request, response) => {
    if (lifetime.signal.aborted || !authorized(request.headers.authorization)) { response.writeHead(403); response.end(); return; }
    const match = /^\/axbridge-probe\/([a-f0-9-]{36})$/.exec(request.url ?? '');
    if (match && request.method === 'GET') { response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' }); response.end(JSON.stringify({ proof: probeProof(ticket.secret, match[1]!) })); return; }
    if (request.headers['x-axbridge-route'] === 'app') {
      if (!appRelay) { response.writeHead(404); response.end(); return; }
      void appRelay.handle(request, response).catch(() => response.destroy()); return;
    }
    request.headers.host = new URL(configuration.hostOrigin).host;
    void relay.handle(request, response).catch(() => response.destroy());
  });
  const adoptSuccessorToken = async (accessToken: string) => {
    if (lifetime.signal.aborted) return;
    // frpc re-reads the token file for every heartbeat; the newest token keeps frps from closing a draining proxy at an older token's expiry.
    const staged = tokenFile + '.next'; await writePrivate(staged, new TextEncoder().encode(accessToken)); await rename(staged, tokenFile);
  };
  const close = (reason: ConnectorFailure, graceMs = 1000, drainMs = 0): Promise<void> => {
    if (stopped) return stopped;
    stopped = (async () => {
      if (drainMs > 0) {
        const until = performance.now() + drainMs;
        while (relay.activeRequests > 0 && performance.now() < until && !options.signal.aborted && !lifetime.signal.aborted) await Bun.sleep(250);
      }
      lifetime.abort(); relay.unpublish(); appRelay?.close(); clearInterval(monitor); clearTimeout(expiry);
      options.signal.removeEventListener('abort', aborted);
      await native?.stop(graceMs);
      server.closeAllConnections();
      if (server.listening) await new Promise<void>((resolve, reject) => server.close(e => e ? reject(e) : resolve()));
      // Cleanup uses a fresh bounded signal even if the user's cancellation caused shutdown.
      const response = await fetch(control.origin + '/bindings/withdraw', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${credential.accessToken}` },
        body: JSON.stringify({ version: 1, ...assignment }), redirect: 'error', signal: AbortSignal.timeout(16_000) }).catch(() => null);
      await response?.body?.cancel();
      // Revoked credentials may no longer authorize withdrawal. Host sweep owns quarantine cleanup.
      for (const path of [tokenFile, configFile]) { try { await unlink(path); } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e; } }
    })();
    void stopped.then(() => closed.resolve(reason), () => closed.resolve(new ConnectorFailure('cleanup_failed', 'shutdown')));
    return stopped;
  };
  const stop = (graceMs: number, drainMs = 0) => close(new ConnectorFailure('stopped', 'shutdown'), graceMs, drainMs);
  const aborted = () => { void close(new ConnectorFailure('stopped', 'shutdown')).catch(() => {}); };
  const expiry = setTimeout(() => { void close(new ConnectorFailure('credential_expired', 'credential')).catch(() => {}); }, Math.max(0, expiresAtMonotonicMs - performance.now())); expiry.unref();
  options.signal.addEventListener('abort', aborted, { once: true });
  try {
    options.signal.throwIfAborted();
    await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    const relayPort = (server.address() as { port: number }).port;
    await writePrivate(tokenFile, new TextEncoder().encode(credential.accessToken));
    await writePrivate(configFile, new TextEncoder().encode(JSON.stringify({ serverAddr: tunnel.hostname, serverPort: Number(tunnel.port || (tunnel.protocol === 'https:' ? 443 : 80)), loginFailExit: true,
      auth: { method: 'oidc', additionalScopes: ['HeartBeats', 'NewWorkConns'], oidc: { tokenSource: { type: 'file', file: { path: tokenFile } } } },
      transport: { protocol: tunnel.protocol === 'https:' ? 'wss' : 'websocket', tls: { enable: false }, poolCount: 0, heartbeatInterval: 1, heartbeatTimeout: 5 },
      log: { to: 'console', level: 'error', disablePrintColor: true },
      proxies: [{ name: frpProxyName(assignment.bridgeId, assignment.generation), type: 'tcp', localIP: '127.0.0.1', localPort: relayPort, remotePort: assignment.forwardPort,
        metadatas: { axbridge_bridge_id: assignment.bridgeId, axbridge_connector_id: assignment.connectorId, axbridge_generation: String(assignment.generation), axbridge_revision: String(assignment.bridgeRevision) } }],
    })));
    const executable = await options.assets.resolve('frpc');
    if (executable.version !== '0.72.0') throw new Error('Unsupported native frp version');
    const confirmed = async () => {
      const result = z.object({ ready: z.boolean() }).strict().safeParse(await connectorJson(await post('/bindings/status', { version: 1, ...assignment }, 'status'), 'status'));
      if (!result.success) throw new ConnectorFailure('invalid_control_response', 'status');
      return result.data.ready;
    };
    let startupFailure: ConnectorFailure | undefined;
    const startup = new AbortController();
    native = await options.supervisor.start(executable, ['-c', configFile], signal => until(async () => {
      try { return await confirmed(); }
      catch (error) {
        const reason = connectorFailure(error, 'status');
        if (!reason.retryable) { startupFailure = reason; startup.abort(); }
        throw reason;
      }
    }, AbortSignal.any([signal, startup.signal])), lifetime.signal, [tokenFile, configFile]);
    const ready = native.ready.catch(async () => {
      await close(startupFailure ?? new ConnectorFailure('native_startup_failed', 'native'));
      throw await closed.promise;
    });
    void native.exited.then(() => { void close(startupFailure ?? new ConnectorFailure('native_exited', 'native')).catch(() => {}); });
    void ready.then(() => {
      if (lifetime.signal.aborted) return;
      monitor = setInterval(() => {
        if (checking || lifetime.signal.aborted) return; checking = true;
        void confirmed().then(ok => { if (!ok) void close(new ConnectorFailure('binding_unavailable', 'status')).catch(() => {}); },
          error => { void close(connectorFailure(error, 'status')).catch(() => {}); }).finally(() => { checking = false; });
      }, 500); monitor.unref();
    }, () => {});
    return { assignment, expiresAtMonotonicMs, ready, closed: closed.promise, stop, adoptSuccessorToken };
  } catch (error) { await close(connectorFailure(error, 'native')); throw await closed.promise; }
}

/** Caller renews/persists through the existing enrollment client first. Never reuse the old session. */
export async function reconnectNativeConnector(previous: ConnectorSession, options: NativeConnectorOptions): Promise<ConnectorSession> {
  await previous.stop(1000);
  return connectNativeConnector(options);
}
