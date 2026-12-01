import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createNativeAssets, digest } from '../src/runtime/assets';
import { createProcessSupervisor } from '../src/runtime/supervisor';
import { privateDirectory } from '../src/secrets/vault-files';
import { createVault } from '../src/secrets/vault';
import { createConnectorStore } from '../src/storage/connector-store';
import { openCredentialStore } from '../src/storage/credential-store';
import { openHostStore } from '../src/storage/host-store';
import { createCredentialAuthority } from '../src/identity/authority';
import { credentialPrincipalId } from '../src/identity/records';
import { startNativeHost } from '../src/tunnel/host';
import { connectNativeConnector, reconnectNativeConnector } from '../src/connector/runtime';
import { startHostGateway } from '../src/app/host';
import { freePort, portClosed, until } from '../src/tunnel/native-http';
import type { NativeEngine } from '../src/runtime/contracts';
import type { ConnectorSession } from '../src/app/connector';
import { createPublicationService } from '../src/bridge/service';
import { createPublicationServer } from '../src/gateway/management';
import { boundedJson } from '../src/tunnel/native-http';
import { BridgeViewSchema, OperationReceiptSchema, type OperationReceipt } from '../src/wire/contracts';
import type { Capability } from '../src/identity/credentials';

const index = process.argv.indexOf('--frp-dir');
if (index < 0 || !process.argv[index + 1]) throw new Error('Supply a verified frp 0.72.0 release with --frp-dir');
const engines = resolve(process.argv[index + 1]!);
const root = await mkdtemp(join(tmpdir(), 'axbridge-lifecycle-'));
const cleanup: Array<() => Promise<unknown> | unknown> = [];
function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
const stage = (name: string) => console.log(JSON.stringify({ test: name, passed: true }));
let session: ConnectorSession | undefined;
try {
  const entries = await Promise.all((['frps', 'frpc'] as NativeEngine[]).map(async engine => {
    const bytes = await readFile(join(engines, engine + (process.platform === 'win32' ? '.exe' : '')));
    return { engine, version: '0.72.0', bytes, sha256: digest(bytes), notices: 'frp 0.72.0 Apache-2.0; ' + await readFile(join(engines, 'LICENSE'), 'utf8') };
  }));
  const assets = await createNativeAssets({ directory: join(root, 'assets'), entries }), supervisor = createProcessSupervisor();
  const hostDirectory = await privateDirectory(join(root, 'host'), true), connectorDirectory = await privateDirectory(join(root, 'connector'), true);
  const store = openCredentialStore(join(root, 'credentials.sqlite')); cleanup.push(() => store.close());
  let hostStore = openHostStore(join(root, 'bridges.sqlite')); cleanup.push(() => hostStore.close());
  const owner = { issuer: 'https://owner.invalid', subject: 'fixture-owner' }, ownerId = credentialPrincipalId(owner);
  const keys = await generateKeyPair('RS256', { extractable: true }), jwk = { ...await exportJWK(keys.publicKey), kid: 'fixture', alg: 'RS256', use: 'sig' };
  let issuer = '';
  const discovery = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch(request) {
    return new URL(request.url).pathname === '/jwks' ? Response.json({ keys: [jwk] }) : Response.json({ issuer, jwks_uri: issuer + '/jwks', id_token_signing_alg_values_supported: ['RS256'] });
  } });
  issuer = `http://127.0.0.1:${discovery.port}`; cleanup.push(() => discovery.stop(true));
  const mint = async (id: string, use: 'agent' | 'connector', ttlSeconds = 120, tokenOwner = owner) => {
    const capabilities: Capability[] = use === 'agent' ? ['bridge:access', 'bridge:manage'] : ['connector:connect'];
    const subject = 'fixture-' + use + '-' + tokenOwner.subject;
    store.register({ credentialId: id, issuer, subject, tokenId: id, owner: tokenOwner, use, audience: use,
      capabilities, bridgeIds: ['alpha'], expiresAt: Date.now() + ttlSeconds * 1000 });
    return new SignJWT({ scope: capabilities.join(' ') }).setProtectedHeader({ alg: 'RS256', kid: jwk.kid, typ: 'at+jwt' }).setIssuer(issuer)
      .setAudience(use).setSubject(subject).setJti(id).setIssuedAt().setExpirationTime(`${ttlSeconds}s`).sign(keys.privateKey);
  };
  const token = await mint('connector-a', 'connector'), agent = await mint('agent-a', 'agent');
  const authority = createCredentialAuthority({ store, allowLoopbackHttp: true, sweepIntervalMs: 25,
    trust: (['connector', 'agent'] as const).map(use => ({ use, issuer, audience: use, jwksUrl: issuer + '/jwks', algorithms: ['RS256'] })) });
  cleanup.push(() => authority.close());
  const controller = new AbortController();
  let native = await startNativeHost({ directory: hostDirectory, assets, supervisor, bridges: hostStore.bridges, credentials: authority,
    issuer, audience: 'connector', allowLoopbackHttp: true, controlPort: await freePort(), forwardPorts: [await freePort()], signal: controller.signal });
  cleanup.push(() => native.close());
  let publication = createPublicationService({ bridges: hostStore.bridges, operations: hostStore.publications, bindings: native.bindings, credentials: authority });
  cleanup.push(() => publication.close());
  let managementServer = createPublicationServer({ service: publication, publicOrigin: 'http://127.0.0.1', allowLoopbackHttp: true });
  cleanup.push(() => managementServer.close());
  const manage = (path: string, body?: unknown, token = agent) => fetch(managementServer.url + path, {
    method: body === undefined ? 'GET' : 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }), signal: AbortSignal.timeout(5000),
  });
  const operation = async (path: string, command: unknown) => OperationReceiptSchema.parse(await boundedJson(await manage(path, command)));
  const completed = async (receipt: OperationReceipt) => {
    let result = receipt;
    await until(async () => {
      result = OperationReceiptSchema.parse(await boundedJson(await manage('/operations/' + receipt.operationId)));
      return result.phase !== 'accepted';
    }, new AbortController().signal, 20_000);
    assert(result.phase === 'applied', 'Publication did not reach its native cleanup barrier');
    return result;
  };
  const creation = { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha' };
  const created = await operation('/bridges', creation);
  assert(created.phase === 'applied' && hostStore.bridges.get('alpha')?.ownerId === ownerId, 'Owner creation failed');
  assert(hostStore.bridges.get('alpha')?.desiredState === 'unpublished', 'Creation exposed bridge by default');
  const publishCommand = { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: 1, desiredState: 'published' };
  await completed(await operation('/bridges/alpha/publication', publishCommand));
  const waiting = BridgeViewSchema.parse(await boundedJson(await manage('/bridges/alpha')));
  assert(waiting.connection === 'waiting', 'Published intent incorrectly declared ready');
  const other = await mint('other-agent', 'agent', 120, { issuer: owner.issuer, subject: 'other-owner' });
  const forbidden = await manage('/bridges/alpha/publication', { ...publishCommand, requestId: crypto.randomUUID(), expectedRevision: 2, desiredState: 'unpublished' }, other);
  assert(forbidden.status === 403, 'Cross-owner command accepted'); await forbidden.body?.cancel();
  const stale = await manage('/bridges/alpha/publication', { ...publishCommand, requestId: crypto.randomUUID(), desiredState: 'unpublished' });
  assert(stale.status === 409 && hostStore.bridges.get('alpha')?.revision === 2, 'Stale command mutated policy'); await stale.body?.cancel();
  stage('owner-create-publish-and-cas-denials');
  const gatewayPort = await freePort(), publicOrigin = `http://127.0.0.1:${gatewayPort}`;
  let gateway = await startHostGateway({ role: 'host', publicOrigin, listen: { hostname: '127.0.0.1', port: gatewayPort }, stateDirectory: root,
    limits: { maxConcurrent: 8, maxBodyBytes: 4096, maxDurationMs: 30_000 } }, { bridges: hostStore.bridges, bindings: native.bindings, credentials: authority });
  cleanup.push(() => gateway.close());
  let writes = 0, contacts = 0;
  const app = Bun.serve({ hostname: '127.0.0.1', port: 0, idleTimeout: 0, async fetch(request) {
    contacts++;
    if (request.method === 'POST') { writes++; return Response.json({ writes }); }
    if (new URL(request.url).searchParams.has('hold')) return new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('data: started\n\n')); } }), { headers: { 'content-type': 'text/event-stream' } });
    return Response.json({ writes });
  } }); cleanup.push(() => app.stop(true));
  const vault = await createVault({ directory: join(root, 'vault'), passphrase: 'synthetic-fixture-only' }); cleanup.push(() => vault.close());
  const connectorStore = createConnectorStore(vault, 'fixture-connector'); cleanup.push(() => connectorStore.close());
  const credential = { version: 1 as const, credentialId: 'connector-a', accessToken: token, expiresAt: Date.now() + 120_000, issuer,
    clientId: 'fixture-client', clientSecret: 'synthetic-client-secret', resource: 'https://connector.invalid' };
  await connectorStore.saveEnrollment({ role: 'connector', hostOrigin: publicOrigin, bridgeId: 'alpha', connectorId: hostStore.bridges.get('alpha')!.connectorId,
    localEndpoint: `http://127.0.0.1:${app.port}/mcp`, credentialRef: 'fixture-connector' }, credential);
  const options = { store: connectorStore, assets, supervisor, directory: connectorDirectory, controlOrigin: native.controlUrl,
    tunnelOrigin: `http://127.0.0.1:${native.controlPort}`, allowLoopbackHttp: true, signal: new AbortController().signal };
  assert(native.bindings.get('alpha') === null, 'Enrollment incorrectly implies ready');
  session = await connectNativeConnector(options); cleanup.push(() => session?.stop(1000)); await session.ready;
  assert(contacts === 0, 'Readiness probe touched private app'); stage('native-ack-and-secret-probe-ready');
  assert(BridgeViewSchema.parse(await boundedJson(await manage('/bridges/alpha'))).connection === 'ready', 'Management did not reflect confirmed native readiness');
  const request = (method = 'GET', query = '') => fetch(publicOrigin + '/b/alpha/mcp' + query, { method, headers: { authorization: `Bearer ${agent}` }, signal: AbortSignal.timeout(5000) });
  const write = await request('POST'); assert(write.ok && (await write.json() as { writes: number }).writes === 1, 'Real app write failed');
  const anonymous = await fetch(publicOrigin + '/b/alpha/mcp'); assert(anonymous.status === 401, 'Anonymous access accepted'); await anonymous.body?.cancel();
  const stream = await request('GET', '?hold=1'), reader = stream.body!.getReader(); await reader.read();
  const oldLease = native.bindings.get('alpha')!, oldGeneration = session.assignment.generation;
  const fresh = await mint('connector-b', 'connector'); authority.revoke('connector-a');
  assert(oldLease.invalidated.aborted, 'Old binding signal survived credential replacement');
  await connectorStore.replaceCredential('connector-a', { ...credential, credentialId: 'connector-b', accessToken: fresh });
  session = await reconnectNativeConnector(session, options); await session.ready;
  assert(session.assignment.generation > oldGeneration, 'Credential renewal reused generation');
  await reader.read(); await reader.cancel();
  const read = await request(); assert(read.ok && (await read.json() as { writes: number }).writes === 1, 'Write replayed or renewed binding inaccessible'); stage('renewal-closes-old-stream-and-rebinds-without-replay');
  const registration = hostStore.bridges.get('alpha')!;
  const active = await request('GET', '?hold=1'), activeReader = active.body!.getReader(); await activeReader.read();
  const activeLease = native.bindings.get('alpha')!;
  const unpublishCommand = { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: registration.revision, desiredState: 'unpublished' };
  const stopped = await operation('/bridges/alpha/publication', unpublishCommand);
  assert(activeLease.invalidated.aborted, 'Unpublish acknowledged before active-access invalidation');
  await Promise.race([activeReader.read(), Bun.sleep(5000).then(() => { throw new Error('Active stream did not close'); })]); await activeReader.cancel();
  const denied = await request('POST'); assert(!denied.ok && writes === 1, 'Unpublish allowed mutation'); await denied.body?.cancel();
  const forwardPort = session.assignment.forwardPort; await session.stop(1000);
  await until(() => portClosed(forwardPort), new AbortController().signal); stage('unpublish-denial-and-native-port-release');
  await completed(stopped);
  const replayed = await operation('/bridges/alpha/publication', unpublishCommand);
  assert(replayed.operationId === stopped.operationId && hostStore.bridges.get('alpha')!.revision === registration.revision + 1, 'Request replay mutated policy twice');
  stage('accepted-active-shutdown-applied-and-idempotent-replay');
  await completed(await operation('/bridges/alpha/publication', { ...publishCommand, requestId: crypto.randomUUID(), expectedRevision: registration.revision + 1 }));
  await until(async () => native.bindings.reservations.get('alpha') === null, new AbortController().signal);
  session = await connectNativeConnector(options); await session.ready;
  const live = native.bindings.get('alpha')!;
  await native.process.stop(1000);
  await until(async () => live.invalidated.aborted, new AbortController().signal);
  const lost = await request('POST'); assert(!lost.ok && writes === 1, 'Host loss accepted write'); await lost.body?.cancel(); stage('owned-frps-loss-fails-closed');
  await session.stop(1000);
  const beforeRestart = session.assignment.generation;
  await native.close();
  await managementServer.close(); await publication.close(); await gateway.close(); await hostStore.close();
  const interruptedCommand = { ...publishCommand, requestId: crypto.randomUUID(), expectedRevision: registration.revision + 2 };
  const interruptedSource = `
    import { openHostStore } from ${JSON.stringify(new URL('../src/storage/host-store.ts', import.meta.url).href)};
    const s=openHostStore(${JSON.stringify(join(root, 'bridges.sqlite'))}); s.publications.claim();
    const op=s.publications.accept(${JSON.stringify(ownerId)},{kind:'publication',command:${JSON.stringify(interruptedCommand)}});
    console.log(JSON.stringify(op.receipt)); process.exit(0);
  `;
  const worker = Bun.spawn([process.execPath, '-e', interruptedSource], { stdout: 'pipe', stderr: 'pipe' });
  const [receiptText, workerError, workerExit] = await Promise.all([new Response(worker.stdout).text(), new Response(worker.stderr).text(), worker.exited]);
  assert(workerExit === 0, 'Interrupted fixture worker failed: ' + workerError);
  const interruptedReceipt = OperationReceiptSchema.parse(JSON.parse(receiptText));
  hostStore = openHostStore(join(root, 'bridges.sqlite'));
  native = await startNativeHost({ directory: hostDirectory, assets, supervisor, bridges: hostStore.bridges, credentials: authority,
    issuer, audience: 'connector', allowLoopbackHttp: true, controlPort: await freePort(), forwardPorts: [forwardPort], signal: controller.signal });
  assert(native.bindings.get('alpha') === null, 'Restart restored a stale ready flag');
  publication = createPublicationService({ bridges: hostStore.bridges, operations: hostStore.publications, bindings: native.bindings, credentials: authority });
  managementServer = createPublicationServer({ service: publication, publicOrigin: 'http://127.0.0.1', allowLoopbackHttp: true });
  gateway = await startHostGateway({ role: 'host', publicOrigin, listen: { hostname: '127.0.0.1', port: gatewayPort }, stateDirectory: root,
    limits: { maxConcurrent: 8, maxBodyBytes: 4096, maxDurationMs: 30_000 } }, { bridges: hostStore.bridges, bindings: native.bindings, credentials: authority });
  assert(BridgeViewSchema.parse(await boundedJson(await manage('/bridges/alpha'))).connection === 'waiting', 'Restart restored ready');
  const recovered = OperationReceiptSchema.parse(await boundedJson(await manage('/operations/' + interruptedReceipt.operationId)));
  assert(recovered.phase === 'failed' && recovered.error === 'interrupted', 'Interrupted operation falsely completed');
  const interruptedReplay = await operation('/bridges/alpha/publication', interruptedCommand);
  assert(interruptedReplay.operationId === interruptedReceipt.operationId && interruptedReplay.revision === registration.revision + 3, 'Interrupted command was replayed');
  const persistedCreation = await operation('/bridges', creation);
  assert(persistedCreation.operationId === created.operationId, 'Creation receipt lost across restart');
  const beforeReady = await request('POST');
  assert(!beforeReady.ok && writes === 1, 'Restart allowed access before reconnect'); await beforeReady.body?.cancel();
  stage('independent-worker-interruption-and-durable-restart');
  options.controlOrigin = native.controlUrl; options.tunnelOrigin = `http://127.0.0.1:${native.controlPort}`;
  const disconnected = new AbortController(); options.signal = disconnected.signal;
  session = await connectNativeConnector(options); await session.ready;
  assert(session.assignment.generation > beforeRestart, 'Restart reused generation');
  const connected = native.bindings.get('alpha')!;
  disconnected.abort(); await session.stop(1000);
  await until(async () => connected.invalidated.aborted && await portClosed(forwardPort), new AbortController().signal);
  stage('restart-generation-and-connector-loss');
  const expiring = await mint('connector-short', 'connector', 12);
  authority.revoke('connector-b');
  await connectorStore.replaceCredential('connector-b', { ...credential, credentialId: 'connector-short', accessToken: expiring, expiresAt: Date.now() + 12_000 });
  options.signal = new AbortController().signal;
  session = await connectNativeConnector(options); await session.ready;
  const shortLease = native.bindings.get('alpha')!;
  await until(async () => shortLease.invalidated.aborted, new AbortController().signal, 15_000);
  await session.stop(1000);
  assert(native.bindings.get('alpha') === null && writes === 1, 'Expired binding accepted access or replayed writes');
  stage('credential-expiry-closes-binding');
  stage('summary');
} finally {
  for (const close of cleanup.reverse()) await close();
  await rm(root, { recursive: true, force: true });
  console.log(JSON.stringify({ test: 'cleanup', temporaryStateRemoved: true }));
}
