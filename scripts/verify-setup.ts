// Interactive real-native proof. Disposable databases/apps only; no public ingress changes.
import { parseArgs } from 'node:util';
import { createInterface } from 'node:readline';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import * as z from 'zod/v4';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { launchHost } from '../src/app/launch-host';
import { createSetupBackend } from '../src/setup/backend';
import { startSetupServer } from '../src/setup/server';
import { privateDirectory, writePrivate } from '../src/secrets/vault-files';
import { launchAssets } from '../src/app/launch-state';
import { freePort, until, portClosed } from '../src/tunnel/native-http';
import type { HostLaunchConfig } from '../src/config/launch';
const { values } = parseArgs({ args: process.argv.slice(2), options: { 'frp-dir': { type: 'string' } }, strict: true });
if (!values['frp-dir']) throw new Error('Verified --frp-dir required');
const lines = createInterface({ input: process.stdin, crlfDelay: Infinity }); const iterator = lines[Symbol.asyncIterator]();
const first = await iterator.next(); if (first.done) throw new Error('Private stdin required');
const secrets = z.object({ passphrase: z.string(), ownerPassword: z.string(), profilePassphrase: z.string() }).parse(JSON.parse(first.value));
const root = await mkdtemp(join(tmpdir(), 'axbridge-guided-proof-')), controller = new AbortController();
const port = await freePort(), controlPort = await freePort(), forwards: number[] = []; while (forwards.length < 9) { const p = await freePort(); if (![port, controlPort, ...forwards].includes(p)) forwards.push(p); }
const origin = `http://127.0.0.1:${port}`;
let writes = 0, httpWrites = 0, calls = 0;
const handler = createMcpHandler(() => { const server = new McpServer({ name: 'setup-proof', version: '1' });
 server.registerTool('read', { description: 'Read disposable count', inputSchema: z.object({}), annotations: { readOnlyHint: true } }, () => ({ content: [{ type: 'text', text: String(writes) }], structuredContent: { writes } }));
 server.registerTool('write', { description: 'Commit one disposable write', inputSchema: z.object({ value: z.string() }) }, () => { writes++; return { content: [{ type: 'text', text: String(writes) }], structuredContent: { writes } }; });
 server.registerTool('hidden', { inputSchema: z.object({}) }, () => { calls++; return { content: [{ type: 'text', text: 'hidden' }] }; });
 server.registerTool('slow', { description: 'Stream progress for N seconds', inputSchema: z.object({ seconds: z.number().int().min(1).max(110) }), annotations: { readOnlyHint: true } }, async ({ seconds }, context) => {
  const token = context.mcpReq._meta?.progressToken; const started = Date.now();
  for (let i = 1; i <= seconds; i++) { await Bun.sleep(1000); if (token !== undefined) await context.mcpReq.notify({ method: 'notifications/progress', params: { progressToken: token, progress: i, total: seconds } }); }
  return { content: [{ type: 'text', text: 'slow-complete' }], structuredContent: { seconds, elapsedMs: Date.now() - started } };
 }); return server;
});
const app = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(request) { const path = new URL(request.url).pathname;
 if (path === '/mcp') return handler.fetch(request);
 if (path === '/api/count' && request.method === 'GET') return Response.json({ writes: httpWrites });
 if (path === '/api/commit' && request.method === 'POST') { await request.json(); httpWrites++; return Response.json({ writes: httpWrites }); }
 return new Response(null, { status: 404 });
} });
let backend: Awaited<ReturnType<typeof createSetupBackend>> | undefined, setup: Awaited<ReturnType<typeof startSetupServer>> | undefined, host: Promise<void> | undefined;
try {
 const assets = await privateDirectory(join(root, 'assets'), true);
 for (const name of ['frps.exe', 'frpc.exe', 'LICENSE']) await writePrivate(join(assets, name), await readFile(join(resolve(values['frp-dir']), name)));
 const asset = async (name: 'frpc' | 'frps') => ({ path: join(assets, name + '.exe'), noticesPath: join(assets, 'LICENSE'), sha256: new Bun.CryptoHasher('sha256').update(await readFile(join(assets, name + '.exe'))).digest('hex') });
 const config: HostLaunchConfig = { role: 'host', stateDirectory: join(root, 'host'), development: true, publicOrigin: origin, listenPort: port, controlPort,
  forwardPorts: forwards, ownerBridgeIds: ['alpha','beta'], maxBridges: 32, identity: { ownerEmail: 'guided-proof@axbridge.invalid', connectorTtlSeconds: 120, agentTtlSeconds: 120, connectorGrantDays: 90 },
  limits: { maxConcurrent: 8, maxBodyBytes: 65536, maxDurationMs: 120000 }, asset: await asset('frps') };
 await launchHost(config, { passphrase: secrets.passphrase, confirmPassphrase: secrets.passphrase, ownerPassword: secrets.ownerPassword }, true, controller.signal);
 host = launchHost(config, { passphrase: secrets.passphrase }, false, controller.signal); void host.catch(() => controller.abort());
 await until(async () => { try { return (await fetch(origin + '/auth/.well-known/openid-configuration')).ok; } catch { return false; } }, controller.signal, 90000);
 const connectorAsset = await asset('frpc');
 backend = await createSetupBackend({ directory: join(root, 'setup'), signal: controller.signal, allowLoopbackHttp: true, renewalLeadMs: 30000,
  assets: directory => launchAssets({ role: 'connector', stateDirectory: directory, asset: connectorAsset }) });
 setup = await startSetupServer({ backend: backend.backend, signal: controller.signal });
 const launcher = join(root, 'bootstrap.html'); await writePrivate(launcher, Buffer.from('<form method="post" action="' + setup.origin + '/bootstrap"><input type="hidden" name="secret" value="' + setup.bootstrapSecret + '"><button>Open private setup</button></form>'));
 console.log(JSON.stringify({ event: 'guided-proof-ready', origin, tunnelOrigin: `http://127.0.0.1:${controlPort}`, setupOrigin: setup.origin, launcher, endpoint: app.url.origin + '/mcp', httpEndpoint: app.url.origin + '/api' }));
 for await (const line of iterator) {
  if (line.trim() === 'q') break;
  if (line.trim() === 'counts') { console.log(JSON.stringify({ event: 'guided-counts', writes, httpWrites, forbiddenCalls: calls })); continue; }
  const command = JSON.parse(line) as { command: string; bridge: string; expected: string[] };
  if (command.command !== 'probe') throw new Error('Unknown proof command');
  const login = await fetch(origin + '/auth/sign-in/email', { method: 'POST', headers: { origin, 'content-type': 'application/json' }, body: JSON.stringify({ email: config.identity.ownerEmail, password: secrets.ownerPassword }) });
  const cookie = login.headers.getSetCookie().map(value => value.split(';')[0]).join('; '); await login.body?.cancel();
  const tokenResponse = await fetch(origin + '/owner/access-token', { method: 'POST', headers: { origin, cookie, 'content-type': 'application/json' }, body: '{}' });
  const token = (await tokenResponse.json() as { access_token: string }).access_token;
  const client = new Client({ name: 'guided-proof', version: '1' }, { versionNegotiation: { mode: 'legacy' } });
  try {
   await client.connect(new StreamableHTTPClientTransport(new URL(origin + '/b/' + command.bridge + '/mcp'), { requestInit: { headers: { authorization: 'Bearer ' + token } } }));
   const names = (await client.listTools()).tools.map(t => t.name).sort(); if (JSON.stringify(names) !== JSON.stringify([...command.expected].sort())) throw new Error('Reviewed discovery mismatch');
   const result = await client.callTool({ name: names.find(n => n.includes('read')) ?? names[0]!, arguments: {} });
   console.log(JSON.stringify({ event: 'guided-native-probe', bridge: command.bridge, tools: names, result, writes, httpWrites, forbiddenCalls: calls }));
  } finally { await client.close(); }
 }
} finally {
 lines.close(); controller.abort(); await setup?.close(); await backend?.close(); await host; await handler.close(); await app.stop(true);
 const listenersClosed = (await Promise.all([port, controlPort, ...forwards].map(portClosed))).every(Boolean);
 await rm(root, { recursive: true, force: true }); console.log(JSON.stringify({ event: 'guided-proof-cleanup', listenersClosed, writes, httpWrites, forbiddenCalls: calls }));
}
