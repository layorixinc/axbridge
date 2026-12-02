import { createServer } from 'node:http';
import { join } from 'node:path';
import { unlink } from 'node:fs/promises';
import { timingSafeEqual } from 'node:crypto';
import * as z from 'zod/v4';
import type { ConnectorSession } from '../app/connector';
import type { ConnectorStore } from '../storage/contracts';
import type { NativeAssets, ProcessSupervisor, ManagedProcess } from '../runtime/contracts';
import { privateDirectory, writePrivate } from '../secrets/vault-files';
import { BindingAssignmentSchema, ConnectorCredentialSchema } from '../wire/contracts';
import { ConnectorConfigSchema } from '../config/connector';
import { createBridgeProxy } from '../transport/bridge-proxy';
import { frpProxyName } from '../tunnel/admission';
import { boundedJson, probeProof, until } from '../tunnel/native-http';

export interface NativeConnectorOptions {
  store: ConnectorStore; assets: NativeAssets; supervisor: ProcessSupervisor; directory: string;
  /** Trusted composition inputs, never destinations selected by remote callers. */
  controlOrigin: string; tunnelOrigin: string; allowLoopbackHttp?: boolean; signal: AbortSignal;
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
  const post = async (path: string, body: unknown) => fetch(control.origin + path, {
    method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${credential.accessToken}` }, body: JSON.stringify(body),
    redirect: 'error', signal: AbortSignal.any([options.signal, AbortSignal.timeout(20_000)]),
  });
  options.signal.throwIfAborted();
  const reservationStarted = performance.now();
  const ticket = z.object({ assignment: BindingAssignmentSchema.omit({ version: true }), secret: z.string().regex(/^[a-f0-9]{64}$/),
    leaseDurationMs: z.number().int().positive().max(2_147_483_647) }).strict().parse(await boundedJson(await post('/bindings/reserve', { bridgeId: configuration.bridgeId })));
  const expiresAtMonotonicMs = reservationStarted + ticket.leaseDurationMs;
  if (expiresAtMonotonicMs <= performance.now()) throw new Error('Connector lease expired in transit');
  const assignment = ticket.assignment;
  if (assignment.bridgeId !== configuration.bridgeId || assignment.connectorId !== configuration.connectorId) throw new Error('Host assignment mismatch');
  let native: ManagedProcess | undefined, stopped: Promise<void> | undefined, monitor: Timer | undefined, checking = false;
  const closed = Promise.withResolvers<void>();
  void closed.promise.catch(() => {});
  const tokenFile = join(directory, `frpc-${crypto.randomUUID()}.jwt`), configFile = join(directory, `frpc-${crypto.randomUUID()}.json`);
  const target = new URL(configuration.localEndpoint); if (target.hostname === 'localhost') target.hostname = '127.0.0.1';
  const relay = createBridgeProxy({ publicOrigin: configuration.hostOrigin, publicPath: '/mcp', upstream: target.href,
    maxConcurrent: 32, maxBodyBytes: 1_048_576, maxDurationMs: 120_000,
    authorize: async () => ({ credentialId: credential.credentialId, revoked: lifetime.signal,
      expiresAt: Date.now() + Math.max(0, expiresAtMonotonicMs - performance.now()) }),
  });
  const authorized = (value: string | undefined) => {
    const expected = Buffer.from(`Bearer ${ticket.secret}`), actual = Buffer.from(value ?? '');
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  };
  const server = createServer((request, response) => {
    if (lifetime.signal.aborted || !authorized(request.headers.authorization)) { response.writeHead(403); response.end(); return; }
    const match = /^\/axbridge-probe\/([a-f0-9-]{36})$/.exec(request.url ?? '');
    if (match && request.method === 'GET') { response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' }); response.end(JSON.stringify({ proof: probeProof(ticket.secret, match[1]!) })); return; }
    request.headers.host = new URL(configuration.hostOrigin).host;
    void relay.handle(request, response).catch(() => response.destroy());
  });
  const stop = (graceMs: number): Promise<void> => {
    if (stopped) return stopped;
    lifetime.abort(); relay.unpublish(); clearInterval(monitor); clearTimeout(expiry);
    options.signal.removeEventListener('abort', aborted);
    stopped = (async () => {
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
    void stopped.then(closed.resolve, closed.reject);
    return stopped;
  };
  const aborted = () => { void stop(1000).catch(() => {}); };
  const expiry = setTimeout(aborted, Math.max(0, expiresAtMonotonicMs - performance.now())); expiry.unref();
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
      const status = z.object({ ready: z.boolean() }).strict().parse(await boundedJson(await post('/bindings/status', { version: 1, ...assignment })));
      return status.ready;
    };
    native = await options.supervisor.start(executable, ['-c', configFile], signal => until(confirmed, signal), lifetime.signal, [tokenFile, configFile]);
    const ready = native.ready;
    void native.exited.then(() => { void stop(1000).catch(() => {}); });
    void ready.then(() => {
      if (lifetime.signal.aborted) return;
      monitor = setInterval(() => {
        if (checking || lifetime.signal.aborted) return; checking = true;
        void confirmed().then(ok => { if (!ok) aborted(); }, aborted).finally(() => { checking = false; });
      }, 500); monitor.unref();
    }, aborted);
    return { assignment, expiresAtMonotonicMs, ready, closed: closed.promise, stop };
  } catch (error) { await stop(1000); throw error; }
}

/** Caller renews/persists through the existing enrollment client first. Never reuse the old session. */
export async function reconnectNativeConnector(previous: ConnectorSession, options: NativeConnectorOptions): Promise<ConnectorSession> {
  await previous.stop(1000);
  return connectNativeConnector(options);
}
