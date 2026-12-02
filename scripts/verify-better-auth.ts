import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { Database } from 'bun:sqlite';
import * as z from 'zod/v4';
import { openBetterAuthIdentity } from '../src/identity/better-auth';
import { createVault } from '../src/secrets/vault';
import { openCredentialStore } from '../src/storage/credential-store';
import { openHostStore } from '../src/storage/host-store';
import { createConnectorStore } from '../src/storage/connector-store';
import { createCredentialAuthority } from '../src/identity/authority';
import { credentialPrincipalId } from '../src/identity/records';
import { createEnrollmentService } from '../src/connector/enrollment-service';
import { createEnrollmentServer } from '../src/connector/enrollment-server';
import { enrollConnector, renewConnector } from '../src/connector/client';
import { connectNativeConnector, reconnectNativeConnector } from '../src/connector/runtime';
import type { ConnectorSession } from '../src/app/connector';
import { createNativeAssets, digest } from '../src/runtime/assets';
import { createProcessSupervisor } from '../src/runtime/supervisor';
import { startNativeHost } from '../src/tunnel/host';
import { startHostGateway } from '../src/app/host';
import { freePort, portClosed, until, boundedJson } from '../src/tunnel/native-http';
import { privateDirectory } from '../src/secrets/vault-files';

function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
const stage = (test: string) => console.log(JSON.stringify({ test, passed: true }));
const root = await mkdtemp(join(tmpdir(), 'axbridge-better-auth-proof-'));
const cleanup: Array<() => unknown | Promise<unknown>> = [];
const identityOnly = process.argv.includes('--identity-only');
const index = process.argv.indexOf('--frp-dir');
let session: ConnectorSession | undefined;
try {
  const vault = await createVault({ directory: join(root, 'vault'), passphrase: crypto.randomUUID() }); cleanup.push(() => vault.close());
  let identity: Awaited<ReturnType<typeof openBetterAuthIdentity>> | undefined;
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, maxRequestBodySize: 65536,
    fetch: request => identity ? identity.handler(request) : new Response(null, { status: 503 }) }); cleanup.push(() => server.stop(true));
  const issuer = `http://127.0.0.1:${server.port}/auth`;
  const settings = { directory: join(root, 'identity'), issuer, secret: crypto.randomUUID() + crypto.randomUUID(),
    owner: { email: 'owner@axbridge.invalid', password: crypto.randomUUID() }, vault, initialize: true, allowLoopbackHttp: true,
    ownerResource: 'https://management.axbridge.invalid', connectorResource: 'https://connector.axbridge.invalid', tokenTtlSeconds: 60 };
  identity = await openBetterAuthIdentity(settings); cleanup.push(() => identity?.close());
  const credentials = openCredentialStore(join(root, 'credentials.sqlite')); cleanup.push(() => credentials.close());
  const authority = createCredentialAuthority({ store: credentials, allowLoopbackHttp: true, sweepIntervalMs: 25, trust: [
    { use: 'agent', issuer, audience: settings.ownerResource, jwksUrl: issuer + '/jwks', algorithms: ['RS256'] },
    { use: 'connector', issuer, audience: settings.connectorResource, jwksUrl: issuer + '/jwks', algorithms: ['RS256'] },
  ] }); cleanup.push(() => authority.close());
  const ownerToken = await identity.ownerAccessToken(), evidence = await authority.inspectIssuerToken('agent', ownerToken);
  assert(evidence, 'Actual owner token rejected');
  const owner = { issuer: evidence.iss, subject: evidence.sub };
  credentials.register({ credentialId: 'owner', issuer, subject: evidence.sub, tokenId: evidence.jti, owner, use: 'agent',
    audience: settings.ownerResource, capabilities: ['bridge:manage', 'bridge:access'], bridgeIds: ['alpha'], expiresAt: evidence.exp * 1000 });
  const before = await identity.connectors.provision(crypto.randomUUID(), () => {});
  assert(await authority.inspectIssuerToken('connector', before.accessToken), 'Actual connector JWT rejected');
  assert(await authority.inspectIssuerToken('agent', before.accessToken) === null, 'Connector JWT crossed owner audience');
  await identity.close(); identity = await openBetterAuthIdentity({ ...settings, initialize: false });
  assert(await authority.inspectIssuerToken('agent', await identity.ownerAccessToken()), 'Persisted owner client/keys failed after reopen');
  stage('embedded-bun-sqlite-owner-connector-jwt-and-persisted-restart');
  if (!identityOnly) {
    const { Client, StreamableHTTPClientTransport } = await import('@modelcontextprotocol/client');
    const { McpServer, createMcpHandler } = await import('@modelcontextprotocol/server');
    assert(index >= 0 && process.argv[index + 1], 'Provide --frp-dir with verified frp 0.72.0 or --identity-only');
    assert(process.platform === 'win32', 'Native proof currently requires the Windows supervisor');
    const release = resolve(process.argv[index + 1]!);
    const entries = await Promise.all((['frps', 'frpc'] as const).map(async engine => {
      const bytes = await readFile(join(release, engine + '.exe'));
      return { engine, version: '0.72.0', bytes, sha256: digest(bytes), notices: await readFile(join(release, 'LICENSE'), 'utf8') };
    }));
    const assets = await createNativeAssets({ directory: join(root, 'assets'), entries }), supervisor = createProcessSupervisor();
    const hostDirectory = await privateDirectory(join(root, 'host'), true), connectorDirectory = await privateDirectory(join(root, 'connector'), true);
    const hostStore = openHostStore(join(root, 'host.sqlite')); cleanup.push(() => hostStore.close());
    hostStore.bridges.save({ id: 'alpha', ownerId: credentialPrincipalId(owner), connectorId: 'connector-alpha', desiredState: 'published' }, null);
    const signal = new AbortController().signal;
    const native = await startNativeHost({ directory: hostDirectory, assets, supervisor, bridges: hostStore.bridges,
      credentials: authority, issuer, audience: settings.connectorResource, allowLoopbackHttp: true,
      controlPort: await freePort(), forwardPorts: [await freePort()], signal }); cleanup.push(() => native.close());
    const enrollmentPort = await freePort(), enrollmentOrigin = `http://127.0.0.1:${enrollmentPort}`;
    const createEnrollment = () => createEnrollmentServer({ port: enrollmentPort, publicOrigin: enrollmentOrigin, allowLoopbackHttp: true,
      service: createEnrollmentService({ catalog: credentials, enrollments: credentials.enrollments, authority, bridges: hostStore.bridges,
        vault, issuer: identity!.connectors }) });
    let enrollment = createEnrollment(); cleanup.push(() => enrollment.close());
    const post = (path: string, body: object) => fetch(enrollmentOrigin + path, { method: 'POST',
      headers: { authorization: `Bearer ${ownerToken}`, 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(15000) });
    const invitation = z.object({ operationId: z.string(), enrollmentToken: z.string() }).passthrough().parse(await boundedJson(await post('/enrollments', {
      version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', ttlSeconds: 120,
    })));
    const db = new Database(join(root, 'app.sqlite')); db.exec('CREATE TABLE commits (id TEXT PRIMARY KEY)'); cleanup.push(() => db.close());
    const count = () => db.query<{ count: number }, []>('SELECT COUNT(*) AS count FROM commits').get()!.count;
    const result = () => ({ content: [{ type: 'text' as const, text: JSON.stringify({ count: count() }) }], structuredContent: { count: count() } });
    const handler = createMcpHandler(() => {
      const mcp = new McpServer({ name: 'embedded-identity-proof', version: '1.0.0' });
      mcp.registerTool('read_count', { description: 'Read synthetic committed count', inputSchema: z.object({}) }, result);
      mcp.registerTool('commit', { description: 'Commit once into isolated SQLite', inputSchema: z.object({ id: z.string() }) }, ({ id }) => {
        db.query('INSERT OR IGNORE INTO commits VALUES (?)').run(id); return result();
      }); return mcp;
    });
    const app = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: request => handler.fetch(request) }); cleanup.push(() => app.stop(true));
    const connectorVault = await createVault({ directory: join(root, 'connector-vault'), passphrase: crypto.randomUUID() }); cleanup.push(() => connectorVault.close());
    const store = createConnectorStore(connectorVault, 'connector'); cleanup.push(() => store.close());
    await enrollConnector({ hostOrigin: enrollmentOrigin, enrollmentToken: invitation.enrollmentToken,
      approvedEndpoint: `http://127.0.0.1:${app.port}/mcp`, store, signal, allowLoopbackHttp: true });
    const replay = await fetch(enrollmentOrigin + '/enrollments/redeem', { method: 'POST', headers: {
      authorization: `Enrollment ${invitation.enrollmentToken}`, 'content-type': 'application/json' }, body: '{"version":1}' });
    assert(replay.status === 409, 'One-use enrollment replay accepted'); await replay.body?.cancel();
    const runtime = { store, assets, supervisor, directory: connectorDirectory, controlOrigin: native.controlUrl,
      tunnelOrigin: `http://127.0.0.1:${native.controlPort}`, allowLoopbackHttp: true, signal };
    await renewConnector({ store, signal, allowLoopbackHttp: true });
    session = await connectNativeConnector(runtime); cleanup.push(() => session?.stop(1000)); await session.ready;
    const gatewayPort = await freePort(), publicOrigin = `http://127.0.0.1:${gatewayPort}`;
    const gateway = await startHostGateway({ role: 'host', publicOrigin, listen: { hostname: '127.0.0.1', port: gatewayPort }, stateDirectory: root,
      limits: { maxConcurrent: 8, maxBodyBytes: 65536, maxDurationMs: 30000 } }, { bridges: hostStore.bridges, bindings: native.bindings, credentials: authority });
    cleanup.push(() => gateway.close());
    const client = new Client({ name: 'better-auth-proof', version: '1.0.0' }, { versionNegotiation: { mode: 'auto' } }); cleanup.push(() => client.close());
    await client.connect(new StreamableHTTPClientTransport(new URL(publicOrigin + '/b/alpha/mcp'), { authProvider: { token: async () => ownerToken } }));
    assert((await client.listTools()).tools.some(tool => tool.name === 'commit'), 'Real MCP discovery failed');
    assert(z.object({ count: z.literal(1) }).parse((await client.callTool({ name: 'commit', arguments: { id: 'one-real-write' } })).structuredContent).count === 1, 'Real MCP mutation failed');
    stage('real-protected-enrollment-one-use-replay-and-native-mcp-write');
    const generation = session.assignment.generation;
    await renewConnector({ store, signal, allowLoopbackHttp: true });
    session = await reconnectNativeConnector(session, runtime); await session.ready;
    assert(session.assignment.generation > generation, 'Renewal retained old generation');
    assert(z.object({ count: z.literal(1) }).parse((await client.callTool({ name: 'read_count', arguments: {} })).structuredContent).count === 1, 'Renewal replayed an application write');
    stage('real-issuer-renewal-rebind-and-no-write-replay');
    await session.stop(1000);
    await enrollment.close(); await identity.close(); identity = await openBetterAuthIdentity({ ...settings, initialize: false }); enrollment = createEnrollment();
    await renewConnector({ store, signal, allowLoopbackHttp: true }); session = await connectNativeConnector(runtime); await session.ready;
    assert(z.object({ count: z.literal(1) }).parse((await client.callTool({ name: 'read_count', arguments: {} })).structuredContent).count === 1, 'Persisted issuer restart failed or replayed writes');
    stage('real-identity-database-reopen-renewal-and-mcp-read');
    const live = native.bindings.get('alpha')!, forwardPort = session.assignment.forwardPort;
    const revoked = z.object({ revoked: z.literal(true), issuerCleanup: z.literal('deleted') }).passthrough()
      .parse(await boundedJson(await post('/enrollments/' + invitation.operationId + '/revoke', { version: 1 })));
    assert(revoked.revoked, 'Revocation did not complete');
    await until(async () => live.invalidated.aborted, signal);
    const denied = await fetch(publicOrigin + '/b/alpha/mcp', { method: 'POST', headers: {
      authorization: `Bearer ${ownerToken}`, 'content-type': 'application/json' }, body: '{}' });
    assert(!denied.ok && count() === 1, 'Revocation admitted a new write'); await denied.body?.cancel();
    let rejected = false;
    try { await renewConnector({ store, signal, allowLoopbackHttp: true }); } catch { rejected = true; }
    assert(rejected, 'Deleted issuer client still renewed');
    await session.stop(1000); await until(() => portClosed(forwardPort), signal);
    stage('real-platform-and-issuer-revocation-stop-access-and-new-issuance');
  }
} finally {
  for (const close of cleanup.reverse()) await close();
  await rm(root, { recursive: true, force: true });
  console.log(JSON.stringify({ test: 'cleanup', privateIdentityPlatformAppStateRemoved: true }));
}
