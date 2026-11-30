import { createServer, type Server } from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Database } from 'bun:sqlite';
import type { Subprocess } from 'bun';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createMcpHandler, McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';
import { createBridgeProxy, type BridgeGrant } from '../src/transport/bridge-proxy';

// Explicit opt-in: exposes synthetic data only, never an existing app/database.
if (!process.argv.includes('--allow-public-test')) throw new Error('Pass --allow-public-test to expose temporary fixture endpoints');
const engineIndex = process.argv.indexOf('--frp-dir');
if (engineIndex < 0 || !process.argv[engineIndex + 1]) throw new Error('Pass --frp-dir with a verified frp v0.72.0 binary directory');
const engine = resolve(process.argv[engineIndex + 1]);
const executable = process.platform === 'win32' ? '.exe' : '';
const onlyIndex = process.argv.indexOf('--only');
const selectedStages = onlyIndex >= 0 ? process.argv[onlyIndex + 1]?.split(',') : undefined;
const stageNames: Record<string, true | undefined> = {
  'public-auth-and-data': true, 'public-sse-and-cancellation': true,
  'public-explicit-cancellation': true, 'disconnect-and-recovery': true,
  'public-expiry': true, 'public-revocation': true, 'public-unpublish': true,
};
if (onlyIndex >= 0 && (!selectedStages?.length || selectedStages.some(name => !Object.hasOwn(stageNames, name)))) {
  throw new Error('--only must name existing verification stages');
}
const executed: string[] = [];
const dir = await mkdtemp(join(tmpdir(), 'axbridge-cancel-'));
const publicOrigin = 'https://axbridge.axsdk.ai';
const connectorHost = 'connect-axbridge.axsdk.ai';
const publicPath = '/b/probe-' + crypto.randomUUID().slice(0, 12) + '/mcp';
const endpoint = publicOrigin + publicPath;
const connectorToken = crypto.randomUUID() + crypto.randomUUID();
const credential = crypto.randomUUID() + crypto.randomUUID();
const revocation = new AbortController();
let grant: BridgeGrant = { credentialId: 'fixture', revoked: revocation.signal, expiresAt: Date.now() + 180_000 };
const children: Subprocess[] = [], clients: Client[] = [];
const log = new Map<string, string>();
const db = new Database(join(dir, 'fixture.sqlite'));
db.exec('CREATE TABLE commits (id TEXT PRIMARY KEY);');
const committed = () => db.query<{ count: number }, []>('SELECT COUNT(*) AS count FROM commits').get()!.count;
let workAborted = 0, workEnded = 0, lastCommitStarted = false;
const jobs = new Map<string, { aborted: boolean; steps: number; finished: boolean }>();
const failures: string[] = [];
function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
function passed(test: string, data: object = {}) { console.log(JSON.stringify({ test, passed: true, ...data })); }
async function until(predicate: () => boolean, what: string, timeout = 10_000) {
  const deadline = Date.now() + timeout;
  // Public integration: observe actual remote events; do not replace network time with fake timers.
  while (!predicate()) { if (Date.now() >= deadline) throw new Error('Timeout: ' + what); await Bun.sleep(20); }
}
async function stage(name: string, run: () => Promise<void>) {
  if (selectedStages && !selectedStages.includes(name)) return;
  executed.push(name);
  try { await run(); } catch (error) { failures.push(name); console.error(JSON.stringify({ test: name, passed: false, error: String(error) })); }
}
function launch(name: string, exe: string, config: string) {
  const child = Bun.spawn([join(engine, exe + executable), '-c', config], { stdout: 'pipe', stderr: 'pipe' });
  children.push(child);
  for (const stream of [child.stdout, child.stderr]) void (async () => {
    const decoder = new TextDecoder();
    for await (const chunk of stream) log.set(name, ((log.get(name) ?? '') + decoder.decode(chunk)).slice(-8000));
  })();
  return child;
}
async function stop(child: Subprocess) { if (child.exitCode === null && child.signalCode === null) child.kill(); await child.exited; }
async function connect(token = credential, requestId?: string) {
  const client = new Client({ name: 'axbridge-lifecycle-proof', version: '1.0.0' }, { versionNegotiation: { mode: process.argv.includes('--legacy') ? 'legacy' : 'auto' } }); clients.push(client);
  await client.connect(new StreamableHTTPClientTransport(new URL(endpoint), {
    authProvider: { token: async () => token },
    requestInit: requestId ? { headers: { 'x-axbridge-request-id': requestId } } : undefined,
  }));
  return client;
}
function result(data: object) { return { content: [{ type: 'text' as const, text: JSON.stringify(data) }], structuredContent: data }; }
const handler = createMcpHandler(() => {
  const server = new McpServer({ name: 'isolated-cancellation-fixture', version: '1.0.0' });
  server.registerTool('read_commits', { description: 'Read the isolated SQLite fixture', inputSchema: z.object({}) }, () => result({ count: committed() }));
  server.registerTool('commit', { description: 'Commit once using a fixture-owned durable key', inputSchema: z.object({ id: z.string().min(1), delayMs: z.number().int().min(0).max(2000) }) }, async ({ id, delayMs }) => {
    db.query('INSERT OR IGNORE INTO commits VALUES (?)').run(id); lastCommitStarted = true;
    if (delayMs) await Bun.sleep(delayMs);
    return result({ count: committed() });
  });
  server.registerTool('work', { description: 'Stream progress until completion or cancellation', inputSchema: z.object({ id: z.string(), steps: z.number().int().min(1).max(100) }) }, async ({ id, steps }, ctx) => {
    const job = { aborted: false, steps: 0, finished: false }; jobs.set(id, job);
    ctx.mcpReq.signal.addEventListener('abort', () => { job.aborted = true; workAborted++; }, { once: true });
    try {
      for (let n = 0; n < steps && !ctx.mcpReq.signal.aborted; n++) {
        await Bun.sleep(75);
        if (ctx.mcpReq.signal.aborted) break;
        job.steps++;
        const token = ctx.mcpReq._meta?.progressToken;
        if (token !== undefined) await ctx.mcpReq.notify({ method: 'notifications/progress', params: { progressToken: token, progress: job.steps, total: steps } });
      }
    } finally { job.finished = true; workEnded++; }
    return result(job);
  });
  return server;
});
const upstream = Bun.serve({ hostname: '127.0.0.1', port: 39173, fetch(req) {
  if (req.headers.get('host') !== '127.0.0.1:39172') return new Response('Invalid Host', { status: 403 });
  if (req.headers.get('origin') && req.headers.get('origin') !== publicOrigin) return new Response('Invalid Origin', { status: 403 });
  if (req.headers.get('authorization') !== 'Bearer upstream-fixture') return new Response('Unauthorized', { status: 401 });
  if (new URL(req.url).pathname !== '/mcp') return new Response('Not found', { status: 404 });
  return handler.fetch(req);
} });
const bridge = createBridgeProxy({
  publicOrigin, publicPath, upstream: 'http://127.0.0.1:39172/mcp', upstreamAuthorization: 'Bearer upstream-fixture',
  authorize: request => request.headers.authorization === 'Bearer ' + credential ? grant : null,
  maxConcurrent: 16, maxBodyBytes: 1024 * 1024, maxDurationMs: 15_000,
});
const gateway: Server = createServer((req, res) => { void bridge.handle(req, res); });
let frps: Subprocess | undefined, frpc: Subprocess | undefined;
try {
  const bound = Promise.withResolvers<void>(); gateway.once('error', bound.reject); gateway.listen(18080, '127.0.0.1', bound.resolve); await bound.promise;
  const serverConfig = join(dir, 'frps.toml'), clientConfig = join(dir, 'frpc.toml');
  await writeFile(serverConfig, `bindAddr="127.0.0.1"\nbindPort=17000\nproxyBindAddr="127.0.0.1"\nauth.method="token"\nauth.token="${connectorToken}"\nallowPorts=[{single=39172}]\nmaxPortsPerClient=1\ntransport.tls.force=false\nlog.to="console"\n`, { mode: 0o600 });
  await writeFile(clientConfig, `serverAddr="${connectorHost}"\nserverPort=443\nloginFailExit=false\nauth.method="token"\nauth.token="${connectorToken}"\ntransport.protocol="wss"\ntransport.tls.enable=true\ntransport.tls.useSystemCa=true\ntransport.tcpMuxKeepaliveInterval=5\ntransport.heartbeatInterval=5\ntransport.heartbeatTimeout=15\nlog.to="console"\n[[proxies]]\nname="cancellation-proof"\ntype="tcp"\nlocalIP="127.0.0.1"\nlocalPort=39173\nremotePort=39172\n`, { mode: 0o600 });
  frps = launch('frps', 'frps', serverConfig);
  await until(() => log.get('frps')?.includes('started successfully') ?? false, 'frps');
  frpc = launch('frpc', 'frpc', clientConfig);
  await until(() => log.get('frpc')?.includes('start proxy success') ?? false, 'public WSS frpc', 30_000);
  const client = await connect();
  passed('public-frp-wss-and-mcp-connect', { runtime: Bun.version, caVerification: true });
  await stage('public-auth-and-data', async () => {
    assert((await fetch(endpoint)).status === 401, 'anonymous request accepted');
    assert((await client.listTools()).tools.some(t => t.name === 'work'), 'missing tool');
    const id = crypto.randomUUID();
    await client.callTool({ name: 'commit', arguments: { id, delayMs: 0 } });
    await client.callTool({ name: 'commit', arguments: { id, delayMs: 0 } });
    const read = await client.callTool({ name: 'read_commits', arguments: {} });
    assert(typeof read.structuredContent === 'object' && read.structuredContent !== null && 'count' in read.structuredContent && read.structuredContent.count === 1, 'commit/durable replay failed');
    passed('public-auth-and-data', { commits: 1 });
  });
  await stage('public-sse-and-cancellation', async () => {
    const progress: number[] = [], start = Date.now();
    await client.callTool({ name: 'work', arguments: { id: crypto.randomUUID(), steps: 5 } }, { onprogress: () => progress.push(Date.now() - start) });
    assert(progress.length >= 4 && progress[0] + 100 < Date.now() - start, 'SSE buffered');
    const id = crypto.randomUUID(), abort = new AbortController();
    let rejected = false;
    try { await client.callTool({ name: 'work', arguments: { id, steps: 100 } }, { signal: abort.signal, onprogress: () => abort.abort() }); } catch { rejected = true; }
    assert(rejected, 'client cancellation not delivered');
    await until(() => jobs.get(id)?.aborted ?? false, 'public cancellation at upstream', 2000);
    passed('public-sse-and-cancellation', { firstProgressMs: progress[0], abortedSteps: jobs.get(id)?.steps });
  });
  await stage('public-explicit-cancellation', async () => {
    const requestId = crypto.randomUUID(), id = crypto.randomUUID();
    const controlled = await connect(credential, requestId), abort = new AbortController();
    const acknowledged = Promise.withResolvers<number>();
    let sent = false, rejected = false, started = 0;
    try {
      await controlled.callTool({ name: 'work', arguments: { id, steps: 100 } }, {
        signal: abort.signal, timeout: 5000,
        onprogress: () => {
          if (sent) return;
          sent = true; started = Date.now();
          void fetch(endpoint + '/cancel', { method: 'POST', headers: {
            authorization: 'Bearer ' + credential, 'x-axbridge-request-id': requestId,
          }, signal: AbortSignal.timeout(2000) }).then(response => {
            acknowledged.resolve(response.status);
            abort.abort();
          }, acknowledged.reject);
        },
      });
    } catch { rejected = true; }
    assert(await acknowledged.promise === 202, 'control request was not accepted');
    assert(rejected, 'controlled client did not abandon the call');
    await until(() => Boolean(jobs.get(id)?.aborted && jobs.get(id)?.finished), 'explicit cancellation completed at upstream', 1500);
    passed('public-explicit-cancellation', { elapsedMs: Date.now() - started, abortedSteps: jobs.get(id)?.steps });
  });
  await stage('disconnect-and-recovery', async () => {
    const before = committed(); lastCommitStarted = false;
    let failed = false;
    const call = client.callTool({ name: 'commit', arguments: { id: crypto.randomUUID(), delayMs: 2000 } }, { timeout: 5000 }).catch(() => { failed = true; });
    await until(() => lastCommitStarted, 'commit before disconnect');
    await stop(frps!); await call;
    assert(failed && committed() === before + 1, 'disconnect/unknown outcome semantics failed');
    frps = launch('frps-restarted', 'frps', serverConfig);
    await until(() => (log.get('frpc')?.match(/start proxy success/g)?.length ?? 0) >= 2, 'frpc reconnect', 30_000);
    const next = await connect();
    const read = await next.callTool({ name: 'read_commits', arguments: {} });
    assert(typeof read.structuredContent === 'object' && read.structuredContent !== null && 'count' in read.structuredContent && read.structuredContent.count === before + 1, 'automatic write replay');
    passed('disconnect-and-recovery', { noAutomaticReplay: true });
  });
  await stage('public-expiry', async () => {
    const expires = new AbortController(); grant = { credentialId: 'fixture', revoked: expires.signal, expiresAt: Date.now() + 1000 };
    const c = await connect(); const id = crypto.randomUUID(); let rejected = false;
    const started = Date.now();
    try { await c.callTool({ name: 'work', arguments: { id, steps: 100 } }, { timeout: 3000, onprogress: () => {} }); } catch { rejected = true; }
    assert(rejected, 'expired stream remained successful');
    await until(() => jobs.get(id)?.aborted ?? false, 'expired upstream', 1000);
    assert(Date.now() - started < 2500, 'expiry response only ended on client timeout');
    assert((await fetch(endpoint, { headers: { authorization: 'Bearer ' + credential } })).status === 401, 'expired credential accepted');
    grant = { credentialId: 'fixture', revoked: revocation.signal, expiresAt: Date.now() + 180_000 };
    passed('public-expiry', { elapsedMs: Date.now() - started });
  });
  await stage('public-revocation', async () => {
    grant = { credentialId: 'fixture', revoked: revocation.signal, expiresAt: Date.now() + 180_000 };
    const c = await connect(); const id = crypto.randomUUID(); let rejected = false, revokedAt = 0;
    try { await c.callTool({ name: 'work', arguments: { id, steps: 100 } }, { timeout: 3000, onprogress: () => { if (!revokedAt) { revokedAt = Date.now(); revocation.abort(); } } }); } catch { rejected = true; }
    await until(() => jobs.get(id)?.aborted ?? false, 'revoked upstream', 1000);
    assert(rejected && Date.now() - revokedAt < 2000, 'revocation not promptly visible downstream');
    assert((await fetch(endpoint, { headers: { authorization: 'Bearer ' + credential } })).status === 401, 'revoked credential accepted');
    passed('public-revocation', { elapsedMs: Date.now() - revokedAt });
  });
  await stage('public-unpublish', async () => {
    const fresh = new AbortController(); grant = { credentialId: 'fixture', revoked: fresh.signal, expiresAt: Date.now() + 180_000 };
    const c = await connect(); const id = crypto.randomUUID(); let rejected = false, stoppedAt = 0;
    try { await c.callTool({ name: 'work', arguments: { id, steps: 100 } }, { timeout: 3000, onprogress: () => { if (!stoppedAt) { stoppedAt = Date.now(); bridge.unpublish(); } } }); } catch { rejected = true; }
    await until(() => jobs.get(id)?.aborted ?? false, 'unpublished upstream', 1000);
    assert(rejected && Date.now() - stoppedAt < 2000, 'unpublish not promptly visible downstream');
    assert((await fetch(endpoint, { headers: { authorization: 'Bearer ' + credential } })).status === 410, 'unpublished route accepted');
    passed('public-unpublish', { elapsedMs: Date.now() - stoppedAt });
  });
  console.log(JSON.stringify({ test: 'summary', passed: failures.length === 0, executed, failures, workAborted, workEnded, samePhysicalPc: true }));
  if (failures.length) process.exitCode = 1;
} catch (error) {
  console.error(String(error));
  console.error(JSON.stringify(Object.fromEntries([...log].map(([name, text]) => [name, text.replaceAll(connectorToken, '<redacted>')]))));
  process.exitCode = 1;
} finally {
  bridge.unpublish();
  await Promise.all(clients.map(c => Promise.race([c.close().catch(() => {}), Bun.sleep(1000)])));
  await Promise.all(children.map(stop));
  gateway.closeAllConnections();
  const closed = Promise.withResolvers<void>();
  gateway.close(() => closed.resolve());
  await closed.promise;
  await upstream.stop(true); db.close(); await rm(dir, { recursive: true, force: true });
  console.log(JSON.stringify({ test: 'cleanup', temporaryFixtureRemoved: true, activeRequests: bridge.activeRequests }));
}
