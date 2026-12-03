// Interactive browser proof with the real CLI, native engine and disposable loopback MCP server.
import { parseArgs } from 'node:util';
import { createInterface } from 'node:readline';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import * as z from 'zod/v4';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { privateDirectory, writePrivate } from '../src/secrets/vault-files';
import { digest } from '../src/runtime/assets';
import { freePort, until, portClosed } from '../src/tunnel/native-http';

const { values } = parseArgs({ args: process.argv.slice(2), strict: true, allowPositionals: false,
  options: { 'frp-dir': { type: 'string' }, executable: { type: 'string' } } });
if (process.platform !== 'win32' || Boolean(values['frp-dir']) === Boolean(values.executable))
  throw new Error('Exactly one of verified Windows --frp-dir or --executable is required');
const executable = values.executable ? resolve(values.executable) : undefined;
const runtimeEnvironment: NodeJS.ProcessEnv = { ...process.env };
if (executable) {
  runtimeEnvironment.PATH = [join(process.env.SystemRoot ?? 'C:\\Windows', 'System32'),
    join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0')].join(';');
  for (const name of Object.keys(runtimeEnvironment)) if (/^(BUN_|NODE_)/i.test(name)) delete runtimeEnvironment[name];
}
const input = createInterface({ input: process.stdin, crlfDelay: Infinity }), lines = input[Symbol.asyncIterator]();
const first = await lines.next();
if (first.done || first.value.length > 16384) throw new Error('Private stdin packet required');
const packet = z.object({ passphrase: z.string().min(12).max(128), ownerPassword: z.string().min(12).max(128), connectorPassphrase: z.string().min(12).max(128) }).strict().parse(JSON.parse(first.value));
const root = await mkdtemp(join(tmpdir(), 'axbridge-owner-ui-')), port = await freePort(), controlPort = await freePort(), forwardPort = await freePort();
const origin = `http://127.0.0.1:${port}`, nonce = crypto.randomUUID();
const children: Array<{ child: ReturnType<typeof Bun.spawn>; events: Array<{ event: string; generation?: number }>; stop(): Promise<void> }> = [];
const report = (value: object) => console.log(JSON.stringify(value));
let app: ReturnType<typeof Bun.serve> | undefined;
async function launch(role: 'host' | 'connector', file: string, secrets: object, initialize = false) {
  const child = Bun.spawn([...(executable ? [executable] : [process.execPath, resolve('src/main.ts')]),
    role, '--config', file, '--secrets-stdin', ...(initialize ? ['--init'] : [])],
    { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe', env: runtimeEnvironment, cwd: executable ? root : undefined });
  const events: Array<{ event: string; generation?: number }> = [];
  let failure: unknown;
  const read = async (stream: ReadableStream<Uint8Array>, structured: boolean) => {
    const decoder = new TextDecoder(); let pending = '', size = 0;
    for await (const chunk of stream) {
      const text = decoder.decode(chunk, { stream: true }); size += text.length;
      if (size > 65536) throw new Error('Bounded diagnostic output exceeded');
      pending += text;
      while (pending.includes('\n')) {
        const end = pending.indexOf('\n'), line = pending.slice(0, end).trim(); pending = pending.slice(end + 1);
        if (structured && line) { const value = z.object({ event: z.string(), generation: z.number().optional() }).passthrough().parse(JSON.parse(line)); events.push(value); report({ event: 'role', role, status: value.event, generation: value.generation }); }
      }
    }
  };
  const collected = Promise.all([read(child.stdout, true), read(child.stderr, false)]).catch(error => { failure = error; });
  child.stdin.write(JSON.stringify(secrets) + '\n'); child.stdin.flush();
  const handle = { child, events, async stop() {
    if (child.exitCode === null && child.signalCode === null) { child.stdin.write('q\n'); child.stdin.flush(); }
    const timer = setTimeout(() => child.kill(), 30000);
    try { await child.exited; await collected; if (failure) throw failure; } finally { clearTimeout(timer); }
  } };
  children.push(handle);
  if (initialize && role === 'host') { await child.exited; await collected; if (child.exitCode !== 0 || failure) throw new Error('Host initialization failed'); }
  else await until(async () => { if (failure || child.exitCode !== null || child.signalCode !== null) throw new Error('Owned role exited before readiness'); return events.some(value => value.event === (role === 'host' ? 'listening' : 'ready')); }, AbortSignal.timeout(90000), 90000);
  return handle;
}
try {
  const directory = await privateDirectory(join(root, 'config'), true), assets = await privateDirectory(join(root, 'assets'), true);
  if (!executable) for (const name of ['frps.exe', 'frpc.exe', 'LICENSE']) await writePrivate(join(assets, name), await readFile(join(resolve(values['frp-dir']!), name)));
  const hostFile = join(directory, 'host.json');
  await writePrivate(hostFile, Buffer.from(JSON.stringify({ role: 'host', stateDirectory: join(root, 'host-state'), development: true, publicOrigin: origin, listenPort: port, controlPort, forwardPorts: [forwardPort], ownerBridgeIds: ['alpha', 'beta'],
    ...(!executable ? { asset: { path: join(assets, 'frps.exe'), noticesPath: join(assets, 'LICENSE'), sha256: digest(await readFile(join(assets, 'frps.exe'))) } } : {}),
    identity: { ownerEmail: 'ui-owner@axbridge.invalid', connectorTtlSeconds: 600 }, limits: { maxConcurrent: 4, maxBodyBytes: 65536, maxDurationMs: 30000 } })));
  await launch('host', hostFile, { passphrase: packet.passphrase, confirmPassphrase: packet.passphrase, ownerPassword: packet.ownerPassword }, true);
  await launch('host', hostFile, { passphrase: packet.passphrase });
  const handler = createMcpHandler(() => { const server = new McpServer({ name: 'owner-ui-proof', version: '1.0.0' }); server.registerTool('read_nonce', { description: 'Read a disposable owner UI proof nonce.', inputSchema: z.object({}), annotations: { readOnlyHint: true } }, () => ({ content: [{ type: 'text', text: nonce }] })); return server; });
  app = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: request => handler.fetch(request) });
  report({ event: 'owner-ui-ready', origin, email: 'ui-owner@axbridge.invalid', nonce, standalone: Boolean(executable) });
  for (;;) {
    const next = await lines.next(); if (next.done || next.value.trim() === 'q') break;
    const command = z.object({ command: z.literal('connect'), enrollmentToken: z.string().regex(/^axenr1_[A-Za-z0-9_-]{43}$/) }).strict().parse(JSON.parse(next.value));
    if (children.some(value => value.events.some(event => event.event === 'ready'))) throw new Error('Only one proof connector allowed');
    const endpoint = `http://127.0.0.1:${app.port}/mcp`, connectorFile = join(directory, 'connector.json');
    await writePrivate(connectorFile, Buffer.from(JSON.stringify({ role: 'connector', stateDirectory: join(root, 'connector-state'), development: true,
      hostOrigin: origin, tunnelOrigin: `http://127.0.0.1:${controlPort}`, issuer: origin + '/auth', localEndpoint: endpoint,
      ...(!executable ? { asset: { path: join(assets, 'frpc.exe'), noticesPath: join(assets, 'LICENSE'), sha256: digest(await readFile(join(assets, 'frpc.exe'))) } } : {}) })));
    await launch('connector', connectorFile, { passphrase: packet.connectorPassphrase, confirmPassphrase: packet.connectorPassphrase, enrollmentToken: command.enrollmentToken, approvedEndpoint: endpoint }, true);
    report({ event: 'owner-ui-connector-ready' });
  }
} finally {
  input.close(); const failures: unknown[] = [];
  for (const child of children.reverse()) try { await child.stop(); } catch (error) { failures.push(error); }
  await app?.stop(true); await rm(root, { recursive: true, force: true });
  report({ event: 'owner-ui-cleanup', removed: true, listenersClosed: await portClosed(port) && await portClosed(controlPort) && await portClosed(forwardPort), failures: failures.length });
  if (failures.length) throw new AggregateError(failures, 'Owned owner UI shutdown failed');
}
