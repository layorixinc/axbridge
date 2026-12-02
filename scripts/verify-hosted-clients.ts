// Opt-in interactive acceptance runtime. Credentials arrive only through the owned stdin pipe.
import { parseArgs } from 'node:util';
import { createInterface } from 'node:readline';
import { mkdtemp, readFile, realpath, rename, rm } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir, hostname } from 'node:os';
import { Database } from 'bun:sqlite';
import * as z from 'zod/v4';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import { privateDirectory, writePrivate } from '../src/secrets/vault-files';
import { digest } from '../src/runtime/assets';
import { boundedJson, freePort, portClosed, until } from '../src/tunnel/native-http';

const { values } = parseArgs({ args: process.argv.slice(2), strict: true, allowPositionals: false,
  options: { 'allow-public-test': { type: 'boolean' }, 'frp-dir': { type: 'string' }, 'recovery-test': { type: 'boolean', default: false } } });
if (!values['allow-public-test'] || !values['frp-dir'] || process.platform !== 'win32') throw new Error('Explicit --allow-public-test and verified Windows --frp-dir required');
const input = createInterface({ input: process.stdin, crlfDelay: Infinity }), lines = input[Symbol.asyncIterator]();
const first = await lines.next();
if (first.done || first.value.length > 16384) throw new Error('Private bounded stdin packet required');
const packet = z.object({ passphrase: z.string().min(12).max(128), ownerPassword: z.string().min(12).max(128), connectorPassphrase: z.string().min(12).max(128) }).strict().parse(JSON.parse(first.value));
const origin = 'https://axbridge.axsdk.ai', resource = origin + '/b/alpha/mcp', email = 'hosted-proof@axbridge.invalid';
const root = await mkdtemp(join(tmpdir(), 'axbridge-hosted-acceptance-')), nonce = crypto.randomUUID();
const recoveryTest = values['recovery-test'], started = performance.now(), faultMarker = join(root, 'config', 'status-outage.once');
const RoleEventSchema = z.object({ event: z.string(), generation: z.number().optional(), code: z.string().optional(), phase: z.string().optional(), httpStatus: z.number().optional() }).passthrough();
type RoleEvent = z.infer<typeof RoleEventSchema>;
const children: Array<{ child: ReturnType<typeof Bun.spawn>; events: RoleEvent[]; stop(): Promise<void> }> = [];
let db: Database | undefined, app: ReturnType<typeof Bun.serve> | undefined;
const assert = (value: unknown, message: string) => { if (!value) throw new Error(message); };
const report = (value: object) => console.log(JSON.stringify({ ...value, elapsedMs: Math.round(performance.now() - started) }));
async function launch(role: 'host' | 'connector', config: string, secrets: object, initialize = false) {
  const child = Bun.spawn([process.execPath, ...(role === 'connector' && recoveryTest ? ['--preload', resolve('scripts/fixtures/connector-status-outage.ts')] : []),
    resolve('src/main.ts'), role, '--config', config, '--secrets-stdin', ...(initialize ? ['--init'] : [])],
    { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe', env: { ...process.env, AXBRIDGE_RECOVERY_TRIGGER: faultMarker } });
  const events: RoleEvent[] = []; let error: unknown;
  const read = async (stream: ReadableStream<Uint8Array>, structured: boolean) => {
    const decoder = new TextDecoder(); let pending = '', length = 0;
    for await (const chunk of stream) {
      const text = decoder.decode(chunk, { stream: true }); length += text.length;
      assert(length < 65536, 'Child diagnostics exceeded bound'); pending += text;
      while (pending.includes('\n')) {
        const end = pending.indexOf('\n'), line = pending.slice(0, end).trim(); pending = pending.slice(end + 1);
        if (structured && line) {
          const value = RoleEventSchema.parse(JSON.parse(line)); events.push(value);
          report({ event: 'hosted-role-event', role, status: value.event, ...(value.generation === undefined ? {} : { generation: value.generation }),
            ...(value.code === undefined ? {} : { code: value.code }), ...(value.phase === undefined ? {} : { phase: value.phase }),
            ...(value.httpStatus === undefined ? {} : { httpStatus: value.httpStatus }) });
        }
      }
    }
  };
  const collected = Promise.all([read(child.stdout, true), read(child.stderr, false)]).catch(reason => { error = reason; });
  child.stdin.write(JSON.stringify(secrets) + '\n'); child.stdin.flush();
  const handle = { child, events,
    async stop() {
      if (child.exitCode === null && child.signalCode === null) { child.stdin.write('q\n'); child.stdin.flush(); }
      const timer = setTimeout(() => child.kill(), 30000);
      try { assert(await child.exited === 0, 'Owned role did not stop cleanly'); await collected; if (error) throw error; }
      finally { clearTimeout(timer); }
    },
  };
  children.push(handle);
  if (initialize && role === 'host') {
    const timer = setTimeout(() => child.kill(), 90000);
    try { assert(await child.exited === 0, 'Host initialization failed'); await collected; }
    finally { clearTimeout(timer); }
  } else await until(async () => {
    if (error) throw error;
    if (events.some(event => event.event === (role === 'host' ? 'listening' : 'ready'))) return true;
    if (child.exitCode !== null || child.signalCode !== null) throw new Error('Role failed: ' + events.map(event => event.event).join(','));
    return false;
  }, new AbortController().signal, 90000);
  return handle;
}
try {
  assert(await portClosed(18080) && await portClosed(17000), 'Existing ingress listeners will not be stopped');
  const directory = await privateDirectory(join(root, 'config'), true), assets = await privateDirectory(join(root, 'assets'), true);
  for (const name of ['frps.exe', 'frpc.exe', 'LICENSE']) await writePrivate(join(assets, name), await readFile(join(resolve(values['frp-dir']!), name)));
  const hostState = join(root, 'host-state'), hostFile = join(directory, 'host.json');
  await writePrivate(hostFile, Buffer.from(JSON.stringify({ role: 'host', stateDirectory: hostState,
    asset: { path: join(assets, 'frps.exe'), noticesPath: join(assets, 'LICENSE'), sha256: digest(await readFile(join(assets, 'frps.exe'))) },
    development: false, publicOrigin: origin, listenPort: 18080, controlPort: 17000, forwardPorts: [await freePort()], ownerBridgeIds: ['alpha'],
    identity: { ownerEmail: email, connectorTtlSeconds: recoveryTest ? 120 : 600, agentTtlSeconds: 90 }, limits: { maxConcurrent: 8, maxBodyBytes: 65536, maxDurationMs: 30000 } })));
  await launch('host', hostFile, { passphrase: packet.passphrase, confirmPassphrase: packet.passphrase, ownerPassword: packet.ownerPassword }, true);
  await launch('host', hostFile, { passphrase: packet.passphrase });
  db = new Database(join(root, 'synthetic.sqlite')); db.exec('CREATE TABLE commits (id TEXT PRIMARY KEY)');
  let commitCalls = 0, workActive = 0, workStarted = 0, workCompleted = 0, workAborted = 0, progressSent = 0;
  const result = () => {
    const commits = db!.query<{ id: string }, []>('SELECT id FROM commits ORDER BY rowid').all().map(row => row.id);
    const data = { nonce, commits, machine: hostname(), commitCalls, workActive, workStarted, workCompleted, workAborted, progressSent };
    return { content: [{ type: 'text' as const, text: JSON.stringify(data) }], structuredContent: data };
  };
  const handler = createMcpHandler(() => {
    const server = new McpServer({ name: 'axbridge-hosted-acceptance', version: '1.0.0' });
    server.registerTool('axbridge_probe_read', { description: 'Read only synthetic axbridge acceptance data. Returns the current test nonce, committed test IDs and machine name; no real files or user data.', inputSchema: z.object({}), annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true } }, () => { report({ event: 'hosted-tool-call', tool: 'axbridge_probe_read' }); return result(); });
    server.registerTool('axbridge_probe_commit', { description: 'Write a unique acceptance-test UUID to a disposable SQLite database. Never changes real app data. Duplicate IDs are idempotent.', inputSchema: z.object({ id: z.uuid() }), annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true } }, ({ id }) => { commitCalls++; db!.query('INSERT OR IGNORE INTO commits VALUES (?)').run(id); report({ event: 'hosted-tool-call', tool: 'axbridge_probe_commit', id, commitCalls }); return result(); });
    if (recoveryTest) server.registerTool('axbridge_probe_work', { description: 'Read-only synthetic acceptance work lasting 1–20 seconds, with progress when requested by the client. No writes or real user data.', inputSchema: z.object({ seconds: z.number().int().min(1).max(20) }), annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true } }, async ({ seconds }, ctx) => {
      workStarted++; workActive++; report({ event: 'hosted-work-started', seconds, workStarted });
      const aborted = () => { workAborted++; report({ event: 'hosted-work-aborted', workAborted }); };
      ctx.mcpReq.signal.addEventListener('abort', aborted, { once: true });
      try {
        for (let n = 1; n <= seconds; n++) {
          await Bun.sleep(1000); ctx.mcpReq.signal.throwIfAborted();
          const token = ctx.mcpReq._meta?.progressToken;
          if (token !== undefined) {
            await ctx.mcpReq.notify({ method: 'notifications/progress', params: { progressToken: token, progress: n, total: seconds } });
            progressSent++; report({ event: 'hosted-work-progress', progress: n, total: seconds });
          }
        }
        workCompleted++; return result();
      } finally {
        ctx.mcpReq.signal.removeEventListener('abort', aborted); workActive--;
        report({ event: 'hosted-work-ended', aborted: ctx.mcpReq.signal.aborted, workCompleted, workAborted });
      }
    });
    return server;
  });
  app = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: request => handler.fetch(request) });
  async function ownerAccess() {
    const login = await fetch(origin + '/auth/sign-in/email', { method: 'POST', headers: { origin, 'content-type': 'application/json' }, body: JSON.stringify({ email, password: packet.ownerPassword }), signal: AbortSignal.timeout(15000) });
    assert(login.ok, 'Fixture owner sign-in failed'); await login.body?.cancel();
    const cookie = login.headers.getSetCookie().map(value => value.split(';')[0]).join('; ');
    const grant = await fetch(origin + '/owner/access-token', { method: 'POST', headers: { origin, cookie, 'content-type': 'application/json' }, body: '{}', signal: AbortSignal.timeout(15000) });
    return { cookie, bearer: z.object({ access_token: z.string() }).passthrough().parse(await boundedJson(grant)).access_token };
  }
  let { cookie, bearer } = await ownerAccess();
  const manage = async (path: string, body: object) => boundedJson(await fetch(origin + path, { method: 'POST', headers: { authorization: 'Bearer ' + bearer, 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(15000) }));
  await manage('/bridges', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha' });
  await manage('/bridges/alpha/publication', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: 1, desiredState: 'published' });
  const invitation = z.object({ enrollmentToken: z.string() }).passthrough().parse(await manage('/enrollments', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', ttlSeconds: 120 }));
  const connectorFile = join(directory, 'connector.json'), endpoint = `http://127.0.0.1:${app.port}/mcp`;
  await writePrivate(connectorFile, Buffer.from(JSON.stringify({ role: 'connector', stateDirectory: join(root, 'connector-state'),
    asset: { path: join(assets, 'frpc.exe'), noticesPath: join(assets, 'LICENSE'), sha256: digest(await readFile(join(assets, 'frpc.exe'))) },
    development: false, hostOrigin: origin, tunnelOrigin: 'https://connect-axbridge.axsdk.ai', issuer: origin + '/auth', localEndpoint: endpoint, renewalLeadMs: 10000 })));
  const connector = await launch('connector', connectorFile, { passphrase: packet.connectorPassphrase, confirmPassphrase: packet.connectorPassphrase, enrollmentToken: invitation.enrollmentToken, approvedEndpoint: endpoint }, true);
  const cookieOnly = await fetch(resource, { method: 'POST', headers: { cookie, 'content-type': 'application/json' }, body: '{}', signal: AbortSignal.timeout(15000) });
  assert(cookieOnly.status === 401 && cookieOnly.headers.get('www-authenticate')?.includes('resource_metadata='), 'Browser cookie bypassed agent authentication or discovery challenge missing'); await cookieOnly.body?.cancel();
  report({ event: 'hosted-acceptance-ready', origin, resource, nonce, runtime: Bun.version, recoveryTest, connectorTtlSeconds: recoveryTest ? 120 : 600,
    agentTtlSeconds: 90, tools: ['axbridge_probe_read', 'axbridge_probe_commit', ...(recoveryTest ? ['axbridge_probe_work'] : [])] });
  for (;;) {
    const next = await lines.next(); if (next.done || next.value.trim() === 'q') break;
    const command = next.value.trim();
    if (command !== 'receipt') {
      assert(recoveryTest && ['status-503', 'native-loss', 'status-503-on-work', 'native-loss-on-work', 'renewal', 'unpublish', 'unpublish-on-work'].includes(command), 'Unknown or disabled hosted acceptance command');
      const generation = connector.events.findLast(event => event.event === 'ready')?.generation ?? 0, before = connector.events.length;
      report({ event: 'hosted-control-started', command, generation });
      if (command.endsWith('-on-work')) await until(async () => workActive > 0, AbortSignal.timeout(90000), 90000);
      if (command.startsWith('status-503')) {
        const staged = join(directory, 'status-outage.pending'); await writePrivate(staged, Buffer.from('503')); await rename(staged, faultMarker);
      } else if (command.startsWith('native-loss')) {
        const executable = (await realpath(join(root, 'connector-state', 'native-cache', 'frpc-0.72.0.exe'))).replaceAll("'", "''");
        const killer = Bun.spawn([join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
          '-NoProfile', '-NonInteractive', '-Command', `$p=@(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq '${executable}' }); if($p.Count -ne 1){throw 'Owned native target not unique'}; Stop-Process -Id $p[0].ProcessId -Force`], { stdout: 'ignore', stderr: 'ignore' });
        assert(await killer.exited === 0, 'Exact owned native termination failed');
      } else if (command.startsWith('unpublish')) {
        ({ bearer } = await ownerAccess());
        await manage('/bridges/alpha/publication', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: 2, desiredState: 'unpublished' });
        report({ event: 'hosted-control-complete', command, generation }); continue;
      }
      await until(async () => {
        assert(connector.child.exitCode === null && connector.child.signalCode === null, 'Connector ended during recovery acceptance');
        return connector.events.slice(before).some(event => event.event === 'ready' && (event.generation ?? 0) > generation);
      }, AbortSignal.timeout(150000), 150000);
      if (command.startsWith('status-503')) assert(connector.events.slice(before).some(event => event.event === 'recovery_fault')
        && connector.events.slice(before).some(event => event.event === 'disconnected' && event.httpStatus === 503), 'One-shot 503 recovery evidence missing');
      if (command.startsWith('native-loss')) assert(connector.events.slice(before).some(event => event.event === 'disconnected'), 'Native loss outcome missing');
      if (command === 'renewal') assert(connector.events.slice(before).some(event => event.event === 'renewing'), 'Scheduled renewal evidence missing');
      report({ event: 'hosted-control-complete', command, generation: connector.events.findLast(event => event.event === 'ready')?.generation }); continue;
    }
    const metadata = new Database(join(hostState, 'credentials.sqlite'), { readonly: true });
    try { report({ event: 'hosted-acceptance-receipt', ...result().structuredContent,
      issued: metadata.query('SELECT client_id AS clientId,COUNT(*) AS tokens FROM hosted_credentials GROUP BY client_id').all(),
      roles: children.map(child => child.events) }); }
    finally { metadata.close(true); }
  }
} catch (error) { report({ event: 'hosted-acceptance-failed', reason: error instanceof Error ? error.message : 'unknown', roles: children.map(child => child.events) }); throw error; }
finally {
  input.close(); const failures: unknown[] = [];
  for (const handle of children.reverse()) if (handle.child.exitCode === null && handle.child.signalCode === null) try { await handle.stop(); } catch (error) { failures.push(error); }
  await app?.stop(true); db?.close(true); await rm(root, { recursive: true, force: true });
  report({ event: 'hosted-acceptance-cleanup', removed: true, cleanRoleShutdown: failures.length === 0 });
  if (failures.length) throw new AggregateError(failures, 'Owned hosted acceptance shutdown failed');
}
