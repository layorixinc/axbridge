import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { basename, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { Database } from 'bun:sqlite';
import * as z from 'zod/v4';
import * as oidc from 'openid-client';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { privateDirectory, writePrivate } from '../src/secrets/vault-files';
import { digest } from '../src/runtime/assets';
import { protectedIssuerFetch } from '../src/connector/issuer';
import { freePort, portClosed, until, boundedJson } from '../src/tunnel/native-http';
import { OperationReceiptSchema } from '../src/wire/contracts';
import { startKeycloakFixture } from './fixtures/keycloak';

function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
const argument = process.argv.indexOf('--frp-dir');
if (argument < 0 || !process.argv[argument + 1] || process.platform !== 'win32') throw new Error('Windows and --frp-dir with verified frp 0.72.0 are required');
const release = resolve(process.argv[argument + 1]!), root = await mkdtemp(join(tmpdir(), 'axbridge-cli-proof-'));
const sensitive: string[] = [crypto.randomUUID(), crypto.randomUUID(), crypto.randomUUID(), crypto.randomUUID()];
const [, ownerSecret, hostPassphrase, connectorPassphrase] = sensitive as [string, string, string, string];
let initialToken = sensitive[0]!;
const children: ReturnType<typeof Bun.spawn>[] = [], output: string[] = [];
const cleanups: Array<() => unknown | Promise<unknown>> = [];
let keycloak: Awaited<ReturnType<typeof startKeycloakFixture>> | undefined;
const keycloakArgument = process.argv.indexOf('--keycloak-dir');
if (keycloakArgument >= 0 && !process.argv[keycloakArgument + 1]) throw new Error('Missing isolated Keycloak distribution directory');
const main = resolve(import.meta.dir, '../src/main.ts');
const signal = () => new AbortController().signal;
const passed = (test: string) => console.log(JSON.stringify({ test, passed: true }));
const traces: Array<{ pid: number; startedAt: number; events: Array<{ event: string; generation?: number; elapsedMs?: number }> }> = [];
const mcpRequests: Array<{ method: string; path: string; session: boolean; status?: number }> = [];
let inspectFailure: (() => Promise<unknown>) | undefined;
async function forceParent(child: ReturnType<typeof Bun.spawn>) {
  const powershell = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const killer = Bun.spawn([powershell, '-NoProfile', '-NonInteractive', '-Command', `Stop-Process -Id ${child.pid} -Force`], { stdout: 'ignore', stderr: 'ignore' });
  assert(await killer.exited === 0, 'OS parent-only termination failed'); await child.exited;
}
function launch(config: string, packet: object, initialize = false) {
  const child = Bun.spawn([process.execPath, main, basename(config).startsWith('connector') ? 'connector' : 'host', '--config', config, '--secrets-stdin', ...(initialize ? ['--init'] : [])], { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe' });
  children.push(child); child.stdin.write(JSON.stringify(packet) + '\n'); child.stdin.flush();
  const events: Array<{ event: string; generation?: number; elapsedMs?: number }> = [], started = performance.now();
  traces.push({ pid: child.pid, startedAt: Date.now(), events });
  const collect = async (stream: ReadableStream<Uint8Array>, structured: boolean) => {
    const decoder = new TextDecoder(); let buffered = '', total = 0;
    for await (const bytes of stream) {
      const text = decoder.decode(bytes, { stream: true }); total += text.length;
      assert(total < 65536, 'CLI diagnostics unbounded'); output.push(text); buffered += text;
      while (buffered.includes('\n')) { const end = buffered.indexOf('\n'), line = buffered.slice(0, end); buffered = buffered.slice(end + 1);
        if (structured && line.trim()) {
          const parsed = z.object({ event: z.string(), generation: z.number().optional() }).passthrough().parse(JSON.parse(line));
          events.push({ event: parsed.event, ...(parsed.generation ? { generation: parsed.generation } : {}), elapsedMs: Math.round(performance.now() - started) });
        }
      }
    }
  };
  const collected = Promise.all([collect(child.stdout, true), collect(child.stderr, false)]);
  async function event(name: string, generation = 0) {
    await until(async () => { if (events.some(e => e.event === name && (e.generation ?? 0) >= generation)) return true;
      if (child.exitCode !== null || child.signalCode !== null) throw new Error('CLI exited before ' + name + ': ' + events.map(e => e.event).join(',')); return false; }, signal(), 60_000);
    return events.findLast(e => e.event === name)!;
  }
  async function exited(expected: number) {
    const exit = await Promise.race([child.exited, Bun.sleep(30_000).then(() => { throw new Error('CLI exit deadline'); })]); await collected;
    assert(exit === expected, 'Unexpected CLI exit code: ' + exit + '; events=' + events.map(e => e.event).join(','));
  }
  async function stop() { child.stdin.write('q\n'); child.stdin.flush(); await exited(0); }
  return { child, events, collected, event, exited, stop };
}
async function noArtifacts(state: string) {
  await until(async () => !(await readdir(join(state, 'native-owned'))).some(name => /^(frpc|frps)-.*\.(json|jwt)$/.test(name)), signal(), 15_000);
}
try {
  const configDirectory = await privateDirectory(join(root, 'config'), true), assetDirectory = await privateDirectory(join(root, 'assets'), true);
  const source = async (engine: string) => {
    const bytes = await readFile(join(release, engine + '.exe')), binary = join(assetDirectory, engine + '.exe'), notice = join(assetDirectory, engine + '.NOTICE');
    await writePrivate(binary, bytes); await writePrivate(notice, await readFile(join(release, 'LICENSE')));
    return { path: binary, sha256: digest(bytes), noticesPath: notice };
  };
  const frps = await source('frps'), frpc = await source('frpc');
  let issuer: string;
  if (keycloakArgument >= 0) {
    keycloak = await startKeycloakFixture(process.argv[keycloakArgument + 1]!, root, ownerSecret);
    cleanups.push(keycloak.close); issuer = keycloak.issuer; initialToken = keycloak.registrationToken; sensitive.push(initialToken);
  } else {
    const node = Bun.which('node'); assert(node, 'Supported Node required only for the reference test issuer');
    const issuerChild = Bun.spawn([node, join(import.meta.dir, 'fixtures/enrollment-issuer.ts')], { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe' }); children.push(issuerChild);
    issuerChild.stdin.write(JSON.stringify({ initialToken, ownerId: 'cli-owner', ownerSecret, connectorTtlSeconds: 24 }) + '\n'); issuerChild.stdin.flush();
    const reader = issuerChild.stdout.getReader(); let first = '';
    while (!first.includes('\n')) { const next = await reader.read(); assert(!next.done, 'Issuer exited'); first += new TextDecoder().decode(next.value); } reader.releaseLock();
    issuer = z.object({ issuer: z.string() }).passthrough().parse(JSON.parse(first)).issuer;
    void new Response(issuerChild.stderr).text();
  }
  const provider = await oidc.discovery(new URL(issuer), 'cli-owner', ownerSecret, undefined, { [oidc.customFetch]: protectedIssuerFetch(issuer, true), execute: [oidc.allowInsecureRequests] });
  const ownerToken = await oidc.clientCredentialsGrant(provider, { resource: 'https://management.axbridge.invalid', scope: 'bridge:manage bridge:access' }); sensitive.push(ownerToken.access_token);
  const jwksUrl = provider.serverMetadata().jwks_uri; assert(jwksUrl, 'Missing provider JWKS');
  const publicPort = await freePort(), controlPort = await freePort(), forwardPort = await freePort(), publicOrigin = `http://127.0.0.1:${publicPort}`;
  const hostState = join(root, 'host-state'), connectorState = join(root, 'connector-state');
  const hostConfig = { role: 'host', stateDirectory: hostState, asset: frps, development: true, publicOrigin, listenPort: publicPort, controlPort, forwardPorts: [forwardPort],
    limits: { maxConcurrent: 8, maxBodyBytes: 65536, maxDurationMs: 30_000 }, ownerBridgeIds: ['alpha'],
    trust: [{ use: 'agent', issuer, audience: 'https://management.axbridge.invalid', jwksUrl, algorithms: ['RS256'], ...(keycloak ? { profile: 'keycloak' } : {}) },
      { use: 'connector', issuer, audience: 'https://connector.axbridge.invalid', jwksUrl, algorithms: ['RS256'], ...(keycloak ? { profile: 'keycloak' } : {}) }],
    connectorIssuer: { issuer, resource: 'https://connector.axbridge.invalid', initialAccessTokenRef: 'issuer-registration' } };
  const hostFile = join(configDirectory, 'host.json'); await writePrivate(hostFile, Buffer.from(JSON.stringify(hostConfig)));
  const initialized = launch(hostFile, { passphrase: hostPassphrase, confirmPassphrase: hostPassphrase, ownerToken: ownerToken.access_token, issuerRegistrationToken: initialToken }, true);
  await initialized.exited(0); assert(await portClosed(publicPort) && await portClosed(controlPort), 'Host init unexpectedly served traffic');
  const wrong = launch(hostFile, { passphrase: 'incorrect-synthetic-passphrase' }); await wrong.exited(1);
  const badHashFile = join(configDirectory, 'host-bad-hash.json'); await writePrivate(badHashFile, Buffer.from(JSON.stringify({ ...hostConfig, asset: { ...frps, sha256: '0'.repeat(64) } })));
  await launch(badHashFile, { passphrase: hostPassphrase }).exited(1);
  assert(await portClosed(publicPort) && await portClosed(controlPort), 'Failed host startup exposed a listener'); passed('explicit-init-wrong-passphrase-and-corrupt-asset-denial');
  let host = launch(hostFile, { passphrase: hostPassphrase }); await host.event('listening');
  await launch(hostFile, { passphrase: hostPassphrase }).exited(1); passed('duplicate-host-launch-denied');
  const manage = (path: string, body?: unknown) => fetch(publicOrigin + path, { method: body ? 'POST' : 'GET', headers: { authorization: `Bearer ${ownerToken.access_token}`, 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}), signal: AbortSignal.timeout(20_000) });
  inspectFailure = async () => {
    const view = await manage('/bridges/alpha').then(async response => ({ status: response.status, body: await response.json() }), () => ({ status: 'unreachable' }));
    return { view, mcpRequests };
  };
  for (const path of ['/handler', '/api/serverinfo', '/healthz', '/__fixture/stats']) { const denied = await manage(path); assert(denied.status === 404, 'Private engine/bootstrap route exposed'); await denied.body?.cancel(); }
  await boundedJson(await manage('/bridges', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha' }));
  const publication = OperationReceiptSchema.parse(await boundedJson(await manage('/bridges/alpha/publication', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: 1, desiredState: 'published' })));
  await until(async () => OperationReceiptSchema.parse(await boundedJson(await manage('/operations/' + publication.operationId))).phase === 'applied', signal());
  const invitation = z.object({ enrollmentToken: z.string() }).passthrough().parse(await boundedJson(await manage('/enrollments', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', ttlSeconds: 60 }))); sensitive.push(invitation.enrollmentToken);
  const db = new Database(join(root, 'mcp.sqlite')); db.exec('CREATE TABLE commits (id TEXT PRIMARY KEY)'); cleanups.push(() => db.close());
  const count = () => db.query<{ count: number }, []>('SELECT COUNT(*) AS count FROM commits').get()!.count;
  const result = () => ({ content: [{ type: 'text' as const, text: JSON.stringify({ count: count() }) }], structuredContent: { count: count() } });
  const handler = createMcpHandler(() => { const mcp = new McpServer({ name: 'cli-proof', version: '1.0.0' });
    mcp.registerTool('read_count', { description: 'Read synthetic committed count', inputSchema: z.object({}) }, result);
    mcp.registerTool('commit', { description: 'Commit once in temporary SQLite', inputSchema: z.object({ id: z.string() }) }, ({ id }) => { db.query('INSERT OR IGNORE INTO commits VALUES (?)').run(id); return result(); }); return mcp; });
  const app = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(request) {
    const entry = { method: request.method, path: new URL(request.url).pathname, session: request.headers.has('mcp-session-id'), status: undefined as number | undefined };
    if (mcpRequests.length < 64) mcpRequests.push(entry);
    const response = await handler.fetch(request); entry.status = response.status; return response;
  } }); cleanups.push(() => app.stop(true));
  const connectorConfig = { role: 'connector', stateDirectory: connectorState, asset: frpc, development: true, hostOrigin: publicOrigin,
    tunnelOrigin: `http://127.0.0.1:${controlPort}`, issuer, localEndpoint: `http://127.0.0.1:${app.port}/mcp`, renewalLeadMs: 5000 };
  const connectorFile = join(configDirectory, 'connector.json'); await writePrivate(connectorFile, Buffer.from(JSON.stringify(connectorConfig)));
  let connector = launch(connectorFile, { passphrase: connectorPassphrase, confirmPassphrase: connectorPassphrase, enrollmentToken: invitation.enrollmentToken, approvedEndpoint: connectorConfig.localEndpoint }, true);
  const ready = await connector.event('ready'); assert(ready.generation, 'Ready generation missing');
  const mcp = new Client({ name: 'real-cli-proof', version: '1.0.0' }, { versionNegotiation: { mode: 'auto' } }); cleanups.push(() => mcp.close());
  await mcp.connect(new StreamableHTTPClientTransport(new URL(publicOrigin + '/b/alpha/mcp'), { authProvider: { token: async () => ownerToken.access_token } }));
  passed('mcp-initialize');
  assert((await mcp.listTools()).tools.some(t => t.name === 'commit'), 'Real MCP discovery failed');
  passed('mcp-discovery');
  assert(z.object({ count: z.literal(1) }).parse((await mcp.callTool({ name: 'commit', arguments: { id: 'one-real-write' } })).structuredContent).count === 1, 'Real MCP mutation failed');
  const legacy = new Client({ name: 'legacy-cli-proof', version: '1.0.0' }, { versionNegotiation: { mode: 'legacy' } });
  try {
    await legacy.connect(new StreamableHTTPClientTransport(new URL(publicOrigin + '/b/alpha/mcp'), { authProvider: { token: async () => ownerToken.access_token } }));
    assert(z.object({ count: z.literal(1) }).parse((await legacy.callTool({ name: 'read_count', arguments: {} })).structuredContent).count === 1, 'Legacy HTTP MCP read failed');
    passed('legacy-http-mcp-read-compatibility');
  } finally { await legacy.close(); }
  const anonymous = await fetch(publicOrigin + '/b/alpha/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }); assert(anonymous.status === 401, 'Anonymous MCP accepted'); await anonymous.body?.cancel();
  await connector.event('ready', ready.generation + 1); assert(count() === 1, 'Renewal replayed an app write'); passed('real-cli-enrollment-mcp-read-write-and-renewal');
  await connector.stop(); await noArtifacts(connectorState); await until(() => portClosed(forwardPort), signal()); passed('orderly-connector-shutdown');
  if (keycloak) await keycloak.restart();
  connector = launch(connectorFile, { passphrase: connectorPassphrase }); await connector.event('ready');
  const connectorFiles = await readdir(join(connectorState, 'native-owned'));
  for (const name of connectorFiles.filter(n => n.endsWith('.jwt'))) sensitive.push(await readFile(join(connectorState, 'native-owned', name), 'utf8'));
  await forceParent(connector.child); await noArtifacts(connectorState); await until(() => portClosed(forwardPort), signal()); passed('forced-connector-death-removes-native-secret-artifacts');
  connector = launch(connectorFile, { passphrase: connectorPassphrase }); await connector.event('ready');
  await forceParent(host.child); await noArtifacts(hostState); await until(() => portClosed(controlPort), signal()); await connector.exited(1); await noArtifacts(connectorState);
  passed('forced-host-death-fails-closed-and-cleans-artifacts');
  host = launch(hostFile, { passphrase: hostPassphrase }); await host.event('listening');
  const waiting = z.object({ desiredState: z.literal('published'), connection: z.literal('waiting') }).passthrough().parse(await boundedJson(await manage('/bridges/alpha'))); assert(waiting.connection === 'waiting', 'Restart restored stale readiness');
  connector = launch(connectorFile, { passphrase: connectorPassphrase }); await connector.event('ready');
  assert(z.object({ count: z.literal(1) }).parse((await mcp.callTool({ name: 'read_count', arguments: {} })).structuredContent).count === 1, 'Restart lost data or replayed writes');
  await boundedJson(await manage('/bridges/alpha/publication', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: 2, desiredState: 'unpublished' }));
  await connector.exited(1); await noArtifacts(connectorState); await host.stop(); await noArtifacts(hostState);
  assert(await portClosed(publicPort) && await portClosed(controlPort), 'Owned CLI listeners survived shutdown');
  const diagnostics = output.join(''); for (const secret of sensitive) assert(!diagnostics.includes(secret), 'Secret leaked into CLI diagnostics');
  passed('cli-restart-policy-unpublish-and-secret-free-diagnostics');
} catch (error) {
  console.error(JSON.stringify({ test: 'failure-status-trace', observedAt: Date.now(), traces, state: await inspectFailure?.().catch(() => ({ inspection: 'failed' })) }));
  throw error;
} finally {
  for (const child of children) { if (child.exitCode === null && child.signalCode === null) child.kill(); await child.exited; }
  for (const close of cleanups.reverse()) await close();
  // Lifetime helpers finish their owned cleanup independently after any verifier failure.
  await Bun.sleep(1000); await rm(root, { recursive: true, force: true });
  console.log(JSON.stringify({ test: 'cleanup', temporaryStateRemoved: true }));
}
