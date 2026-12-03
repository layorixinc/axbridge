import { appendFile, mkdtemp, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { basename, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { parseArgs } from 'node:util';
import { Database } from 'bun:sqlite';
import * as z from 'zod/v4';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { privateDirectory, writePrivate } from '../src/secrets/vault-files';
import { digest } from '../src/runtime/assets';
import { freePort, portClosed, until, boundedJson } from '../src/tunnel/native-http';
import { OperationReceiptSchema } from '../src/wire/contracts';
import { decodeJwt } from 'jose';
import { pauseOwnedProcess } from './fixtures/owned-process-pause';

function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
const { values } = parseArgs({ args: process.argv.slice(2), strict: true, allowPositionals: false,
  options: { 'frp-dir': { type: 'string' }, executable: { type: 'string' }, 'allow-public-test': { type: 'boolean', default: false }, 'recovery-test': { type: 'boolean', default: false }, 'operations-test': { type: 'boolean', default: false } } });
if ((!values['frp-dir'] && !values.executable) || process.platform !== 'win32') throw new Error('Windows and --frp-dir or --executable are required');
if (values.executable && (values['frp-dir'] || values['allow-public-test'] || values['recovery-test'] || values['operations-test']))
  throw new Error('Standalone acceptance is isolated and cannot combine source/public/fault-preload modes');
const publicTest = values['allow-public-test'];
const recoveryTest = values['recovery-test'];
const operationsTest = values['operations-test'];
if (operationsTest && (publicTest || recoveryTest)) throw new Error('Operational proof is isolated loopback-only and cannot combine modes');
const release = values['frp-dir'] ? resolve(values['frp-dir']) : undefined, root = await mkdtemp(join(tmpdir(), 'axbridge-cli-proof-'));
const standalone = values.executable ? resolve(values.executable) : undefined;
const isolatedDirectory = join(root, 'standalone'), isolatedExecutable = join(isolatedDirectory, 'axbridge.exe');
const isolatedEnv: NodeJS.ProcessEnv = { ...process.env, PATH: [join(process.env.SystemRoot ?? 'C:\\Windows', 'System32'),
  join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0')].join(';') };
for (const name of Object.keys(isolatedEnv)) if (/^(BUN_|NODE_)/i.test(name)) delete isolatedEnv[name];
const sensitive: string[] = [crypto.randomUUID(), crypto.randomUUID(), crypto.randomUUID()];
const [ownerPassword, hostPassphrase, connectorPassphrase] = sensitive as [string, string, string];
const children: ReturnType<typeof Bun.spawn>[] = [], output: string[] = [];
const cleanups: Array<() => unknown | Promise<unknown>> = [];
const main = resolve(import.meta.dir, '../src/main.ts');
const signal = () => new AbortController().signal;
const passed = (test: string, fields: object = {}) => console.log(JSON.stringify({ test, passed: true, ...fields }));
type RoleEvent = { event: string; generation?: number; elapsedMs?: number; code?: string; phase?: string; httpStatus?: number };
const traces: Array<{ pid: number; startedAt: number; events: RoleEvent[] }> = [];
const mcpRequests: Array<{ method: string; path: string; session: boolean; status?: number }> = [];
let inspectFailure: (() => Promise<unknown>) | undefined;
async function forceParent(child: ReturnType<typeof Bun.spawn>) {
  const powershell = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const killer = Bun.spawn([powershell, '-NoProfile', '-NonInteractive', '-Command', `Stop-Process -Id ${child.pid} -Force`], { stdout: 'ignore', stderr: 'ignore' });
  assert(await killer.exited === 0, 'OS parent-only termination failed'); await child.exited;
}
function launch(config: string, packet?: object, initialize = false) {
  const isConnector = basename(config).startsWith('connector');
  const argv = standalone ? [isolatedExecutable] : [process.execPath,
    ...(isConnector && recoveryTest ? ['--preload', resolve(import.meta.dir, 'fixtures/connector-status-outage.ts')] : []), main];
  const child = Bun.spawn([...argv, isConnector ? 'connector' : 'host', '--config', config, '--secrets-stdin', ...(initialize ? ['--init'] : [])],
    { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe', cwd: standalone ? isolatedDirectory : undefined,
      env: standalone ? isolatedEnv : { ...process.env, AXBRIDGE_RECOVERY_TRIGGER: join(root, 'config/status-outage.once') } });
  children.push(child);
  const unlock = (value: object) => { child.stdin.write(JSON.stringify(value) + '\n'); child.stdin.flush(); };
  if (packet) unlock(packet);
  const events: RoleEvent[] = [], started = performance.now();
  traces.push({ pid: child.pid, startedAt: Date.now(), events });
  const collect = async (stream: ReadableStream<Uint8Array>, structured: boolean) => {
    const decoder = new TextDecoder(); let buffered = '', total = 0;
    for await (const bytes of stream) {
      const text = decoder.decode(bytes, { stream: true }); total += text.length;
      assert(total < 65536, 'CLI diagnostics unbounded'); output.push(text); buffered += text;
      while (buffered.includes('\n')) { const end = buffered.indexOf('\n'), line = buffered.slice(0, end); buffered = buffered.slice(end + 1);
        if (structured && line.trim()) {
          const parsed = z.object({ event: z.string(), generation: z.number().optional(), code: z.string().optional(), phase: z.string().optional(), httpStatus: z.number().optional() }).passthrough().parse(JSON.parse(line));
          events.push({ event: parsed.event, ...(parsed.generation ? { generation: parsed.generation } : {}),
            ...(parsed.code ? { code: parsed.code } : {}), ...(parsed.phase ? { phase: parsed.phase } : {}),
            ...(parsed.httpStatus === undefined ? {} : { httpStatus: parsed.httpStatus }), elapsedMs: Math.round(performance.now() - started) });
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
  async function stop() {
    if (child.exitCode === null && !events.some(e => e.event === 'failed' || e.event === 'stopped')) {
      try { child.stdin.write('q\n'); child.stdin.flush(); } catch { /* exited() retains and checks the actual exit outcome. */ }
    }
    await exited(0);
  }
  return { child, events, collected, event, exited, stop, unlock };
}
async function noArtifacts(state: string) {
  await until(async () => !(await readdir(join(state, 'native-owned'))).some(name => /^(frpc|frps)-.*\.(json|jwt)$/.test(name)), signal(), 15_000);
}
try {
  const configDirectory = await privateDirectory(join(root, 'config'), true), assetDirectory = await privateDirectory(join(root, 'assets'), true);
  if (standalone) {
    await privateDirectory(isolatedDirectory, true);
    const bytes = await readFile(standalone); await writePrivate(isolatedExecutable, bytes);
    assert(digest(await readFile(isolatedExecutable)) === digest(bytes), 'Isolated executable copy changed');
    const where = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'where.exe');
    for (const name of ['bun', 'node']) {
      const check = Bun.spawn([where, name], { env: isolatedEnv, cwd: isolatedDirectory, stdout: 'ignore', stderr: 'ignore' });
      assert(await check.exited !== 0, 'Developer runtime remains on isolated PATH: ' + name);
    }
    const poison = join(root, 'unexpected-preload.ts');
    await writeFile(poison, 'throw new Error("Unexpected runtime autoload executed");');
    await writeFile(join(isolatedDirectory, 'bunfig.toml'), 'preload = [' + JSON.stringify(poison.replaceAll('\\', '/')) + ']\n');
    await writeFile(join(isolatedDirectory, '.env'), 'BUN_OPTIONS=--preload=' + poison.replaceAll('\\', '/') + '\n');
    passed('standalone-copied-without-source-node-modules-or-runtime-on-path');
  }
  const source = async (engine: string) => {
    const bytes = await readFile(join(release!, engine + '.exe')), binary = join(assetDirectory, engine + '.exe'), notice = join(assetDirectory, engine + '.NOTICE');
    await writePrivate(binary, bytes); await writePrivate(notice, await readFile(join(release!, 'LICENSE')));
    return { path: binary, sha256: digest(bytes), noticesPath: notice };
  };
  const frps = standalone ? undefined : await source('frps'), frpc = standalone ? undefined : await source('frpc');
  // The actual host process owns the issuer; no Node/Java/standalone issuer fixture participates.
  const publicPort = publicTest ? 18080 : await freePort(), controlPort = publicTest ? 17000 : await freePort(), forwardPort = await freePort();
  const publicOrigin = publicTest ? 'https://axbridge.axsdk.ai' : `http://127.0.0.1:${publicPort}`;
  if (!await portClosed(publicPort) || !await portClosed(controlPort)) throw new Error('Verification ingress ports are occupied; no existing service will be stopped');
  const hostState = join(root, 'host-state'), connectorState = join(root, 'connector-state');
  const issuer = publicOrigin + '/auth';
  const hostConfig = { role: 'host', stateDirectory: hostState, asset: frps, development: !publicTest, publicOrigin, listenPort: publicPort, controlPort, forwardPorts: [forwardPort],
    limits: { maxConcurrent: 8, maxBodyBytes: 65536, maxDurationMs: 30_000 }, ownerBridgeIds: ['alpha'],
    identity: { ownerEmail: 'owner@axbridge.invalid', connectorTtlSeconds: 45 } };
  const hostFile = join(configDirectory, 'host.json'); await writePrivate(hostFile, Buffer.from(JSON.stringify(hostConfig)));
  const initialized = launch(hostFile, { passphrase: hostPassphrase, confirmPassphrase: hostPassphrase, ownerPassword }, true);
  await initialized.exited(0); assert(await portClosed(publicPort) && await portClosed(controlPort), 'Host init unexpectedly served traffic');
  const wrong = launch(hostFile, { passphrase: 'incorrect-synthetic-passphrase' }); await wrong.exited(1);
  const badHashFile = join(configDirectory, 'host-bad-hash.json');
  await writePrivate(badHashFile, Buffer.from(JSON.stringify({ ...hostConfig,
    asset: standalone ? { path: isolatedExecutable, sha256: digest(await readFile(isolatedExecutable)), noticesPath: isolatedExecutable }
      : { ...frps!, sha256: '0'.repeat(64) } })));
  await launch(badHashFile, { passphrase: hostPassphrase }).exited(1);
  if (standalone) {
    const cache = join(hostState, 'native-cache', 'frps-0.72.0.exe');
    await appendFile(cache, Buffer.from([0]));
    await launch(hostFile, { passphrase: hostPassphrase }).exited(1);
    await rm(cache);
    passed('standalone-external-override-and-corrupt-cache-denied');
  }
  assert(await portClosed(publicPort) && await portClosed(controlPort), 'Failed host startup exposed a listener'); passed('explicit-init-wrong-passphrase-and-corrupt-asset-denial');
  let host = launch(hostFile, { passphrase: hostPassphrase }); await host.event('listening');
  await launch(hostFile, { passphrase: hostPassphrase }).exited(1); passed('duplicate-host-launch-denied');
  let ownerToken = '', ownerCookie = '';
  const externalTokenIds = new Set<string>();
  const signInOwner = async () => {
    const response = await fetch(publicOrigin + '/auth/sign-in/email', { method: 'POST', headers: { origin: publicOrigin, 'content-type': 'application/json' },
      body: JSON.stringify({ email: hostConfig.identity.ownerEmail, password: ownerPassword }), signal: AbortSignal.timeout(15000) });
    assert(response.ok, 'Real owner login failed');
    const session = z.object({ token: z.string() }).passthrough().parse(await response.json()); sensitive.push(session.token);
    const cookie = response.headers.getSetCookie().map(value => value.split(';')[0]).join('; '); sensitive.push(cookie);
    ownerCookie = cookie;
    if (publicTest) {
      const sessionCookie = response.headers.getSetCookie().find(value => value.startsWith('__Secure-better-auth.session_token='));
      assert(sessionCookie && /;\s*Secure(?:;|$)/i.test(sessionCookie) && /;\s*HttpOnly(?:;|$)/i.test(sessionCookie)
        && /;\s*SameSite=Lax(?:;|$)/i.test(sessionCookie) && !/;\s*Domain=/i.test(sessionCookie), 'Public owner session cookie lost its host-only security attributes');
    }
    const grant = await fetch(publicOrigin + '/owner/access-token', { method: 'POST', headers: { origin: publicOrigin, cookie, 'content-type': 'application/json' },
      body: '{}', signal: AbortSignal.timeout(15000) });
    if (!grant.ok) {
      let code = 'unclassified';
      try { const body: unknown = await grant.json(); if (body && typeof body === 'object' && 'code' in body
        && typeof body.code === 'string' && /^[a-z0-9_]{1,80}$/.test(body.code)) code = body.code; } catch { /* Never reflect provider/private payloads. */ }
      console.error(JSON.stringify({ test: 'owner-issuance-failure', status: grant.status, code, retryAfter: grant.headers.get('retry-after') }));
      throw new Error('Operational owner issuance rejected');
    }
    ownerToken = z.object({ access_token: z.string(), token_type: z.literal('Bearer') }).passthrough().parse(await boundedJson(grant)).access_token;
    sensitive.push(ownerToken);
    externalTokenIds.add(z.string().parse(decodeJwt(ownerToken).jti));
  };
  const discovery = await fetch(issuer + '/.well-known/openid-configuration');
  assert(z.object({ issuer: z.literal(issuer) }).passthrough().parse(await boundedJson(discovery)).issuer === issuer, 'Embedded discovery origin changed');
  const csrf = await fetch(publicOrigin + '/owner/access-token', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  assert(csrf.status === 403, 'Owner token action omitted Origin protection'); await csrf.body?.cancel();
  const unauthenticated = await fetch(publicOrigin + '/owner/access-token', { method: 'POST', headers: { origin: publicOrigin, 'content-type': 'application/json' }, body: '{}' });
  assert(unauthenticated.status === 401, 'Anonymous owner token issued'); await unauthenticated.body?.cancel();
  const protectedRequests = [
    { path: '/bridges', body: { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha' } },
    { path: '/enrollments', body: { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', ttlSeconds: 60 } },
    { path: '/bindings/reserve', body: { bridgeId: 'alpha' } },
  ];
  for (const { path, body } of protectedRequests) {
    const attempts: Record<string, string>[] = [{}, { authorization: 'Bearer invalid-synthetic-credential' }];
    for (const headers of attempts) {
      const denied = await fetch(publicOrigin + path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body), signal: AbortSignal.timeout(15000) });
      assert(denied.status === 401, 'Anonymous/invalid credential reached protected route: ' + path); await denied.body?.cancel();
    }
  }
  passed(publicTest ? 'public-https-discovery-owner-csrf-and-route-denial' : 'local-discovery-owner-csrf-and-route-denial');
  await signInOwner(); passed('real-embedded-owner-signin-discovery-and-durable-policy');
  const manage = (path: string, body?: unknown) => fetch(publicOrigin + path, { method: body ? 'POST' : 'GET', headers: { authorization: `Bearer ${ownerToken}`, 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}), signal: AbortSignal.timeout(20_000) });
  inspectFailure = async () => {
    const view = await manage('/bridges/alpha').then(async response => ({ status: response.status, body: await response.json() }), () => ({ status: 'unreachable' }));
    return { view, mcpRequests };
  };
  for (const path of ['/handler', '/api/serverinfo', '/healthz', '/auth/sign-up/email', '/auth/oauth2/register', '/auth/oauth2/create-client', '/auth/token']) { const denied = await manage(path); assert(denied.status === 404, 'Private engine/bootstrap route exposed'); await denied.body?.cancel(); }
  await boundedJson(await manage('/bridges', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha' }));
  const publication = OperationReceiptSchema.parse(await boundedJson(await manage('/bridges/alpha/publication', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: 1, desiredState: 'published' })));
  await until(async () => OperationReceiptSchema.parse(await boundedJson(await manage('/operations/' + publication.operationId))).phase === 'applied', signal());
  const invitation = z.object({ operationId: z.uuid(), enrollmentToken: z.string() }).passthrough().parse(await boundedJson(await manage('/enrollments', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', ttlSeconds: 60 }))); sensitive.push(invitation.enrollmentToken);
  const db = new Database(join(root, 'mcp.sqlite')); db.exec('CREATE TABLE commits (id TEXT PRIMARY KEY)'); cleanups.push(() => db.close());
  const count = () => db.query<{ count: number }, []>('SELECT COUNT(*) AS count FROM commits').get()!.count;
  const result = () => ({ content: [{ type: 'text' as const, text: JSON.stringify({ count: count() }) }], structuredContent: { count: count() } });
  let streamsAborted = 0, commitCalls = 0;
  const handler = createMcpHandler(() => { const mcp = new McpServer({ name: 'cli-proof', version: '1.0.0' });
    mcp.registerTool('read_count', { description: 'Read synthetic committed count', inputSchema: z.object({}) }, result);
    mcp.registerTool('commit', { description: 'Commit once in temporary SQLite', inputSchema: z.object({ id: z.string() }) }, ({ id }) => { commitCalls++; db.query('INSERT OR IGNORE INTO commits VALUES (?)').run(id); return result(); });
    mcp.registerTool('work', { description: 'Stream synthetic progress without changing data', inputSchema: z.object({ steps: z.number().int().min(1).max(100) }) }, async ({ steps }, ctx) => {
      ctx.mcpReq.signal.addEventListener('abort', () => { streamsAborted++; }, { once: true });
      for (let n = 0; n < steps && !ctx.mcpReq.signal.aborted; n++) {
        await Bun.sleep(150);
        if (ctx.mcpReq.signal.aborted) break;
        const token = ctx.mcpReq._meta?.progressToken;
        if (token !== undefined) await ctx.mcpReq.notify({ method: 'notifications/progress', params: { progressToken: token, progress: n + 1, total: steps } });
      }
      return result();
    });
    return mcp; });
  const app = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(request) {
    const entry = { method: request.method, path: new URL(request.url).pathname, session: request.headers.has('mcp-session-id'), status: undefined as number | undefined };
    if (mcpRequests.length < 64) mcpRequests.push(entry);
    const response = await handler.fetch(request); entry.status = response.status; return response;
  } }); cleanups.push(() => app.stop(true));
  const connectorConfig = { role: 'connector', stateDirectory: connectorState, asset: frpc, development: !publicTest, hostOrigin: publicOrigin,
    tunnelOrigin: publicTest ? 'https://connect-axbridge.axsdk.ai' : `http://127.0.0.1:${controlPort}`, issuer, localEndpoint: `http://127.0.0.1:${app.port}/mcp`, renewalLeadMs: 5000 };
  const connectorFile = join(configDirectory, 'connector.json'); await writePrivate(connectorFile, Buffer.from(JSON.stringify(connectorConfig)));
  let connector = launch(connectorFile, { passphrase: connectorPassphrase, confirmPassphrase: connectorPassphrase, enrollmentToken: invitation.enrollmentToken, approvedEndpoint: connectorConfig.localEndpoint }, true);
  const ready = await connector.event('ready'); assert(ready.generation, 'Ready generation missing');
  const beforeDenied = mcpRequests.length;
  for (const authorization of ['', 'Bearer invalid-synthetic-credential']) {
    const denied = await fetch(publicOrigin + '/b/alpha/mcp', { method: 'POST', headers: { authorization, 'content-type': 'application/json' }, body: '{}', signal: AbortSignal.timeout(15000) });
    assert(denied.status === 401, 'Anonymous/invalid MCP credential accepted on ready route'); await denied.body?.cancel();
  }
  assert(mcpRequests.length === beforeDenied, 'Denied MCP request reached the application');
  const mcp = new Client({ name: 'real-cli-proof', version: '1.0.0' }, { versionNegotiation: { mode: 'auto' } }); cleanups.push(() => mcp.close());
  await mcp.connect(new StreamableHTTPClientTransport(new URL(publicOrigin + '/b/alpha/mcp'), { authProvider: { token: async () => ownerToken } }));
  passed('mcp-initialize');
  assert((await mcp.listTools()).tools.some(t => t.name === 'commit'), 'Real MCP discovery failed');
  passed('mcp-discovery');
  assert(z.object({ count: z.literal(1) }).parse((await mcp.callTool({ name: 'commit', arguments: { id: 'one-real-write' } })).structuredContent).count === 1, 'Real MCP mutation failed');
  const progress: number[] = [];
  await mcp.callTool({ name: 'work', arguments: { steps: 10 } }, { onprogress: () => progress.push(Date.now()), timeout: 10000 });
  assert(progress.length >= 3 && progress[0]! + 100 < Date.now() && count() === 1, 'Incremental MCP progress was buffered or changed data');
  passed(publicTest ? 'actual-host-public-wss-mcp-read-write-and-incremental-sse' : 'actual-host-local-mcp-incremental-sse');
  const legacy = new Client({ name: 'legacy-cli-proof', version: '1.0.0' }, { versionNegotiation: { mode: 'legacy' } });
  try {
    await legacy.connect(new StreamableHTTPClientTransport(new URL(publicOrigin + '/b/alpha/mcp'), { authProvider: { token: async () => ownerToken } }));
    assert(z.object({ count: z.literal(1) }).parse((await legacy.callTool({ name: 'read_count', arguments: {} })).structuredContent).count === 1, 'Legacy HTTP MCP read failed');
    passed('legacy-http-mcp-read-compatibility');
  } finally { await legacy.close(); }
  const anonymous = await fetch(publicOrigin + '/b/alpha/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }); assert(anonymous.status === 401, 'Anonymous MCP accepted'); await anonymous.body?.cancel();
  await connector.event('ready', ready.generation + 1); assert(count() === 1, 'Renewal replayed an app write'); passed('real-cli-enrollment-mcp-read-write-and-renewal');
  if (operationsTest) {
    const metadata = new Database(join(hostState, 'credentials.sqlite'), { readonly: true }); cleanups.push(() => metadata.close());
    const grants = () => metadata.query<{ token_id: string; expires_at: number }, []>("SELECT token_id,expires_at FROM credentials WHERE purpose='agent'").all()
      .filter(record => !externalTokenIds.has(record.token_id));
    const readManagement = async () => {
      const response = await fetch(publicOrigin + '/owner/bridges', { headers: { cookie: ownerCookie }, signal: AbortSignal.timeout(10000) });
      assert(response.status === 200, 'Operational owner management read failed');
      z.object({ bridges: z.array(z.object({ bridgeId: z.string() })) }).parse(await boundedJson(response));
    };
    await readManagement(); const firstGrant = grants()[0]; assert(firstGrant, 'Internal management grant missing');
    const soakStarted = performance.now(), firstGeneration = connector.events.findLast(e => e.event === 'ready')!.generation!;
    let samples = 0, lastExternal = performance.now(), readFailures = 0;
    while (performance.now() - soakStarted < 12 * 60_000) {
      await Bun.sleep(20_000);
      if (performance.now() - lastExternal >= 4 * 60_000) { await signInOwner(); lastExternal = performance.now(); }
      await readManagement();
      await until(async () => {
        try { return z.object({ count: z.literal(1) }).parse((await mcp.callTool({ name: 'read_count', arguments: {} }, { timeout: 5000 })).structuredContent).count === 1; }
        catch { readFailures++; return false; }
      }, signal(), 15_000);
      assert(count() === 1 && commitCalls === 1, 'Operational read/renewal replayed a mutation');
      samples++;
      passed('operational-soak-sample', { sample: samples, elapsedMs: Math.round(performance.now() - soakStarted), generation: connector.events.findLast(e => e.event === 'ready')!.generation, readFailures });
    }
    const afterGrants = grants(), lastGeneration = connector.events.findLast(e => e.event === 'ready')!.generation!;
    assert(afterGrants.length >= 2 && firstGrant.expires_at <= Date.now(), 'Real management grant expiry did not rotate');
    assert(lastGeneration > firstGeneration + 2, 'Sustained connector renewal was not exercised');
    passed('twelve-minute-real-renewal-and-owner-grant-expiry', { samples, firstGeneration, lastGeneration, internalGrants: afterGrants.length, readFailures, commits: count(), commitCalls });
    const beforePause = lastGeneration, pause = await pauseOwnedProcess(connector.child, connectorFile, 60000);
    try {
      await Bun.sleep(50_000);
      const unavailable = await fetch(publicOrigin + '/b/alpha/mcp', { headers: { authorization: 'Bearer ' + ownerToken }, signal: AbortSignal.timeout(10000) });
      assert(unavailable.status === 503, 'Suspended expired connector remained accessible'); await unavailable.body?.cancel();
      const view = z.object({ connection: z.string() }).parse(await boundedJson(await manage('/bridges/alpha')));
      assert(view.connection !== 'ready', 'Suspended connector retained Ready');
    } finally { await pause.finished; }
    await until(async () => connector.child.exitCode !== null || connector.events.some(e => e.event === 'ready' && e.generation! > beforePause), signal(), 60000);
    let resumedAutomatically = connector.child.exitCode === null;
    if (!resumedAutomatically) {
      await connector.exited(1); await noArtifacts(connectorState);
      await launch(connectorFile, { passphrase: 'incorrect-synthetic-passphrase' }).exited(1);
      const locked = launch(connectorFile);
      await Bun.sleep(2000);
      assert(locked.child.exitCode === null && locked.events.length === 0 && await portClosed(forwardPort), 'Connector served before explicit unlock');
      locked.unlock({ passphrase: connectorPassphrase }); connector = locked;
    }
    const restored = await connector.event('ready', beforePause + 1);
    assert(z.object({ count: z.literal(1) }).parse((await mcp.callTool({ name: 'read_count', arguments: {} })).structuredContent).count === 1 && commitCalls === 1, 'Resume/restart replayed writes or lost access');
    passed('owned-process-suspension-fails-closed-and-recovers', { resumedAutomatically, generation: restored.generation, commits: count(), commitCalls });
  }
  if (recoveryTest) {
    const before = connector.events.findLast(e => e.event === 'ready')!.generation!;
    const stagedOutage = join(configDirectory, 'status-outage.pending');
    await writePrivate(stagedOutage, Buffer.from('503'));
    await rename(stagedOutage, join(configDirectory, 'status-outage.once'));
    await connector.event('recovery_fault'); await connector.event('ready', before + 1);
    assert(connector.events.some(e => e.event === 'disconnected' && e.code === 'control_unavailable' && e.httpStatus === 503), 'Status outage reason was lost');
    assert(z.object({ count: z.literal(1) }).parse((await mcp.callTool({ name: 'read_count', arguments: {} })).structuredContent).count === 1 && commitCalls === 1, 'Status recovery replayed a mutation or lost app access');
    passed('single-http-503-recovers-new-generation-without-write-replay');
    const generation = connector.events.findLast(e => e.event === 'ready')!.generation!;
    const ownedExecutable = join(connectorState, 'native-cache', 'frpc-0.72.0.exe').replaceAll("'", "''");
    const killer = Bun.spawn([join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
      '-NoProfile', '-NonInteractive', '-Command', `$p=@(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq '${ownedExecutable}' }); if($p.Count -ne 1){throw 'Owned native target not unique'}; Stop-Process -Id $p[0].ProcessId -Force`], { stdout: 'ignore', stderr: 'pipe' });
    assert(await killer.exited === 0, 'Failed to terminate the exact fixture-owned frpc');
    await connector.event('ready', generation + 1);
    assert(z.object({ count: z.literal(1) }).parse((await mcp.callTool({ name: 'read_count', arguments: {} })).structuredContent).count === 1 && commitCalls === 1, 'Native recovery replayed a mutation or lost app access');
    passed('actual-owned-native-loss-recovers-new-generation-without-write-replay');
  }
  await connector.stop(); await noArtifacts(connectorState); await until(() => portClosed(forwardPort), signal()); passed('orderly-connector-shutdown');
  connector = launch(connectorFile, { passphrase: connectorPassphrase }); await connector.event('ready');
  const connectorFiles = await readdir(join(connectorState, 'native-owned'));
  for (const name of connectorFiles.filter(n => n.endsWith('.jwt'))) sensitive.push(await readFile(join(connectorState, 'native-owned', name), 'utf8'));
  await forceParent(connector.child); await noArtifacts(connectorState); await until(() => portClosed(forwardPort), signal()); passed('forced-connector-death-removes-native-secret-artifacts');
  connector = launch(connectorFile, { passphrase: connectorPassphrase }); const beforeHostLoss = await connector.event('ready');
  await forceParent(host.child); await noArtifacts(hostState); await until(() => portClosed(controlPort), signal());
  await connector.event('reconnecting'); await noArtifacts(connectorState);
  passed('forced-host-loss-fails-closed-before-recovery');
  host = launch(hostFile, operationsTest ? undefined : { passphrase: hostPassphrase });
  if (operationsTest) {
    await Bun.sleep(2000);
    assert(host.child.exitCode === null && host.events.length === 0 && await portClosed(publicPort) && await portClosed(controlPort), 'Host restarted without explicit vault unlock');
    host.unlock({ passphrase: hostPassphrase });
    passed('host-restart-waits-for-explicit-private-unlock');
  }
  await host.event('listening');
  await signInOwner(); passed('host-process-restart-preserves-owner-account-issuer-keys-and-scoped-access');
  await connector.event('ready', beforeHostLoss.generation! + 1);
  assert(z.object({ count: z.literal(1) }).parse((await mcp.callTool({ name: 'read_count', arguments: {} })).structuredContent).count === 1, 'Restart lost data or replayed writes');
  const abortedBefore = streamsAborted, unpublish = Promise.withResolvers<void>(); let requested = false, streamRejected = false;
  const active = mcp.callTool({ name: 'work', arguments: { steps: 100 } }, {
    timeout: 8000, onprogress: () => {
      if (requested) return; requested = true;
      void manage('/bridges/alpha/publication', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: 2, desiredState: 'unpublished' })
        .then(boundedJson).then(() => unpublish.resolve(), unpublish.reject);
    },
  }).catch(() => { streamRejected = true; });
  await Promise.race([unpublish.promise, active.then(() => { if (!requested) throw new Error('Stream never reached unpublish boundary'); })]);
  await unpublish.promise; await active;
  await until(() => Promise.resolve(streamsAborted > abortedBefore), signal(), 5000);
  assert(streamRejected && count() === 1, 'Unpublish failed to terminate active MCP work or replayed a write');
  const stopped = await fetch(publicOrigin + '/b/alpha/mcp', { headers: { authorization: `Bearer ${ownerToken}` }, signal: AbortSignal.timeout(10000) });
  assert(stopped.status === 410, 'Unpublished bridge admitted new access'); await stopped.body?.cancel();
  passed(publicTest ? 'actual-host-public-unpublish-terminates-active-upstream' : 'actual-host-local-unpublish-terminates-active-upstream');
  await connector.exited(1); await noArtifacts(connectorState);
  const republish = OperationReceiptSchema.parse(await boundedJson(await manage('/bridges/alpha/publication', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: 3, desiredState: 'published' })));
  await until(async () => OperationReceiptSchema.parse(await boundedJson(await manage('/operations/' + republish.operationId))).phase === 'applied', signal());
  connector = launch(connectorFile, { passphrase: connectorPassphrase }); await connector.event('ready');
  await boundedJson(await manage('/enrollments/' + invitation.operationId + '/revoke', { version: 1 }));
  await connector.exited(1); await noArtifacts(connectorState);
  assert(connector.events.some(e => e.code === 'authorization_denied') && commitCalls === 1, 'Revoked enrollment recovered access or replayed writes');
  passed('explicit-enrollment-revocation-remains-terminal');
  await host.stop(); await noArtifacts(hostState);
  assert(await portClosed(publicPort) && await portClosed(controlPort), 'Owned CLI listeners survived shutdown');
  const diagnostics = output.join(''); for (const secret of sensitive) assert(!diagnostics.includes(secret), 'Secret leaked into CLI diagnostics');
  passed('cli-restart-policy-unpublish-and-secret-free-diagnostics');
  console.log(JSON.stringify({ test: 'summary', passed: true, standalone: Boolean(standalone), publicHttpsWss: publicTest, recoveryTest, operationsTest, samePhysicalPc: true, commits: count(), commitCalls }));
} catch (error) {
  console.error(JSON.stringify({ test: 'failure-status-trace', observedAt: Date.now(), traces,
    state: await inspectFailure?.().catch(() => ({ inspection: 'failed' })) }));
  throw error;
} finally {
  for (const child of children) { if (child.exitCode === null && child.signalCode === null) child.kill(); await child.exited; }
  for (const close of cleanups.reverse()) await close();
  // Lifetime helpers finish their owned cleanup independently after any verifier failure.
  await Bun.sleep(1000); await rm(root, { recursive: true, force: true });
  console.log(JSON.stringify({ test: 'cleanup', temporaryStateRemoved: true }));
}
