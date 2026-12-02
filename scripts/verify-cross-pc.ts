import { parseArgs } from 'node:util';
import { createInterface } from 'node:readline';
import { mkdtemp, readFile, rm, cp } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir, hostname } from 'node:os';
import * as z from 'zod/v4';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { privateDirectory, writePrivate } from '../src/secrets/vault-files';
import { digest } from '../src/runtime/assets';
import { boundedJson, freePort, portClosed, until } from '../src/tunnel/native-http';

const { values } = parseArgs({ args: process.argv.slice(2), strict: true, allowPositionals: false,
  options: { 'allow-public-test': { type: 'boolean' }, 'frp-dir': { type: 'string' }, ssh: { type: 'string' }, 'owner-ui': { type: 'boolean', default: false } } });
if (!values['allow-public-test'] || !values['frp-dir'] || !values.ssh || process.platform !== 'win32'
    || !/^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$/.test(values.ssh)) throw new Error('Windows, --allow-public-test, --frp-dir and an approved --ssh user@host are required');
const target = values.ssh, release = resolve(values['frp-dir']);
const ownerInput = values['owner-ui'] ? createInterface({ input: process.stdin, crlfDelay: Infinity }) : undefined;
const ownerLines = ownerInput?.[Symbol.asyncIterator]();
const secrets: string[] = [];
if (ownerLines) {
  try {
    const first = await ownerLines.next();
    assert(!first.done && first.value.length <= 16384, 'Private bounded stdin packet required');
    const packet = z.object({ passphrase: z.string().min(12).max(128), ownerPassword: z.string().min(12).max(128),
      connectorPassphrase: z.string().min(12).max(128) }).strict().parse(JSON.parse(first.value));
    secrets.push(packet.passphrase, packet.ownerPassword, packet.connectorPassphrase);
  } catch { ownerInput!.close(); throw new Error('Invalid private owner-UI input packet'); }
} else secrets.push(crypto.randomUUID(), crypto.randomUUID(), crypto.randomUUID());
const [passphrase, password, connectorPassphrase] = secrets as [string, string, string];
const root = await mkdtemp(join(tmpdir(), 'axbridge-cross-pc-'));
const origin = 'https://axbridge.axsdk.ai', id = crypto.randomUUID(), remoteName = 'axbridge-cross-pc-' + id;
interface OwnedChild {
  child: ReturnType<typeof Bun.spawn>;
  events: Array<Record<string, unknown> & { event: string }>;
  event(name: string, generation?: number): Promise<Record<string, unknown> & { event: string }>;
  exited(expected: number): Promise<void>;
  stop(fixture?: boolean): Promise<void>;
}
const children: OwnedChild[] = [];
const diagnostics: string[] = [];
let remoteRoot: string | undefined, remoteBun = '', remoteMachine = '', client: Client | undefined;
function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
const passed = (test: string, fields: object = {}) => console.log(JSON.stringify({ test, passed: true, ...fields }));
const quote = (value: string) => "'" + value.replaceAll("'", "''") + "'";
const sshOptions = ['-T', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no'];
const remoteCommand = (code: string) => ['ssh', ...sshOptions, target, 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' + Buffer.from("$ErrorActionPreference='Stop'; " + code, 'utf16le').toString('base64')];
async function finite(command: string[], timeout = 60000) {
  const child = Bun.spawn(command, { stdin: 'ignore', stdout: 'pipe', stderr: 'pipe' });
  const timer = setTimeout(() => child.kill(), timeout);
  try {
    const [out, err, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
    assert(out.length + err.length < 1000000, 'Unbounded setup diagnostics');
    if (code !== 0) throw new Error('Isolated setup failed: ' + err.slice(-2000));
    return out.trim();
  } finally { clearTimeout(timer); }
}
function launch(command: string[], packet?: object): OwnedChild {
  const child = Bun.spawn(command, { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe' });
  const events: Array<Record<string, unknown> & { event: string }> = [];
  let stderr = '';
  let error: unknown;
  const collect = async (stream: ReadableStream<Uint8Array>, structured: boolean) => {
    const decoder = new TextDecoder(); let buffered = '', total = 0;
    for await (const bytes of stream) {
      const text = decoder.decode(bytes, { stream: true }); total += text.length;
      if (!structured) stderr = (stderr + text).slice(-2000);
      assert(total < 65536, 'Unbounded child diagnostics'); diagnostics.push(text); buffered += text;
      while (buffered.includes('\n')) {
        const end = buffered.indexOf('\n'), line = buffered.slice(0, end).trim(); buffered = buffered.slice(end + 1);
        if (structured && line) events.push(z.object({ event: z.string() }).passthrough().parse(JSON.parse(line)));
      }
    }
  };
  const collected = Promise.all([collect(child.stdout, true), collect(child.stderr, false)]).catch(reason => { error = reason; });
  if (packet) { child.stdin.write(JSON.stringify(packet) + '\n'); child.stdin.flush(); }
  const handle = {
    child, events,
    async event(name: string, generation = 0) {
      await until(async () => {
        if (error) throw error;
        if (events.some(e => e.event === name && Number(e.generation ?? 0) >= generation)) return true;
        if (child.exitCode !== null || child.signalCode !== null) {
          await collected;
          if (events.some(e => e.event === name && Number(e.generation ?? 0) >= generation)) return true;
          // This fixture starts before any remote credential exists. Never print later CLI stderr.
          throw new Error('Child exited before ' + name + ': ' + events.map(e => e.event).join(',') + (name === 'fixture-ready' ? '; ' + stderr : ''));
        }
        return false;
      }, new AbortController().signal, 90000);
      return events.findLast(e => e.event === name)!;
    },
    async exited(expected: number) {
      const timer = setTimeout(() => child.kill(), 30000);
      try { const code = await child.exited; await collected; if (error) throw error; assert(code === expected, 'Unexpected owned child exit: ' + code); }
      finally { clearTimeout(timer); }
    },
    async stop(fixture = false) {
      if (child.exitCode === null && child.signalCode === null) { if (fixture) child.stdin.end(); else { child.stdin.write('q\n'); child.stdin.flush(); } }
      await handle.exited(0);
    },
  };
  children.push(handle); return handle;
}
async function configureConnector(endpoint: string) {
  const configFile = remoteRoot + '/connector.json';
  const config = { role: 'connector', stateDirectory: remoteRoot + '/connector-state', development: false,
    asset: { path: remoteRoot + '/frpc.exe', noticesPath: remoteRoot + '/LICENSE', sha256: digest(await readFile(join(release, 'frpc.exe'))) },
    hostOrigin: origin, tunnelOrigin: 'https://connect-axbridge.axsdk.ai', issuer: origin + '/auth', localEndpoint: endpoint, renewalLeadMs: 10000 };
  await finite(remoteCommand(`[System.IO.File]::WriteAllBytes(${quote(configFile)},[Convert]::FromBase64String(${quote(Buffer.from(JSON.stringify(config)).toString('base64'))})); $a=Get-Acl -LiteralPath ${quote(configFile)}; $a.SetOwner([System.Security.Principal.WindowsIdentity]::GetCurrent().User); Set-Acl -LiteralPath ${quote(configFile)} -AclObject $a`));
  return (init = false) => remoteCommand(`& ${quote(remoteBun)} ${quote(remoteRoot + '/src/main.ts')} connector --config ${quote(configFile)} --secrets-stdin ${init ? '--init' : ''}; exit $LASTEXITCODE`);
}
try {
  assert(await portClosed(18080) && await portClosed(17000), 'Existing ingress listeners will not be stopped');
  const info = JSON.parse(await finite(remoteCommand(`$r=Join-Path $env:TEMP ${quote(remoteName)}; New-Item -ItemType Directory -Path $r | Out-Null; $acl=New-Object System.Security.AccessControl.DirectorySecurity; $acl.SetAccessRuleProtection($true,$false); $user=[System.Security.Principal.WindowsIdentity]::GetCurrent().User; $acl.SetOwner($user); $rule=New-Object System.Security.AccessControl.FileSystemAccessRule($user,'FullControl','ContainerInherit,ObjectInherit','None','Allow'); $acl.AddAccessRule($rule); Set-Acl -LiteralPath $r -AclObject $acl; @{root=$r;machine=$env:COMPUTERNAME} | ConvertTo-Json -Compress`)));
  const remote = z.object({ root: z.string(), machine: z.string() }).parse(info);
  remoteRoot = remote.root.replaceAll('\\', '/'); remoteBun = remoteRoot + '/bun.exe'; remoteMachine = remote.machine;
  assert(remoteMachine.toLowerCase() !== hostname().toLowerCase(), 'Second machine identity equals host machine');
  assert(remoteRoot.endsWith('/' + remoteName), 'Unexpected remote temporary directory');
  const stage = await privateDirectory(join(root, 'transfer'), true);
  for (const file of ['src', 'package.json', 'bun.lock']) await cp(resolve(file), join(stage, file), { recursive: true });
  await privateDirectory(join(stage, 'test'), true);
  await cp(resolve('test/vault-files.test.ts'), join(stage, 'test/vault-files.test.ts'));
  // Preserve the authored fixture's import paths in the uploaded tree.
  await finite(['tar', '-cf', join(root, 'transfer.tar'), '-C', stage, 'src', 'test', 'package.json', 'bun.lock']);
  await finite(['scp', ...sshOptions.filter(x => x !== '-T'), join(root, 'transfer.tar'), `${target}:${remoteRoot}/transfer.tar`]);
  await finite(['scp', ...sshOptions.filter(x => x !== '-T'), resolve('scripts/fixtures/cross-pc-mcp.ts'), `${target}:${remoteRoot}/fixture.ts`]);
  // Match the verified host runtime in this private directory; never upgrade the remote installation or relax the lockfile.
  const runtimeDigest = digest(await readFile(process.execPath));
  await finite(['scp', ...sshOptions.filter(x => x !== '-T'), process.execPath, `${target}:${remoteBun}`]);
  await finite(remoteCommand(`if((Get-FileHash -Algorithm SHA256 -LiteralPath ${quote(remoteBun)}).Hash.ToLowerInvariant() -ne ${quote(runtimeDigest)}){throw 'Transferred runtime digest mismatch'}`));
  await finite(remoteCommand(`tar -xf ${quote(remoteRoot + '/transfer.tar')} -C ${quote(remoteRoot)}; if($LASTEXITCODE -ne 0){throw 'Extract failed'}; Set-Location ${quote(remoteRoot)}; & ${quote(remoteBun)} install --frozen-lockfile --ignore-scripts --cache-dir ${quote(remoteRoot + '/cache')}; if($LASTEXITCODE -ne 0){throw 'Dependency install failed'}; New-Item -ItemType Directory -Path ${quote(remoteRoot + '/scripts/fixtures')} | Out-Null; Move-Item -LiteralPath ${quote(remoteRoot + '/fixture.ts')} -Destination ${quote(remoteRoot + '/scripts/fixtures/cross-pc-mcp.ts')}`), 180000);
  await finite(remoteCommand(`& ${quote(remoteBun)} test ${quote(remoteRoot + '/test/vault-files.test.ts')}; if($LASTEXITCODE -ne 0){throw 'Remote private-file ownership regression failed'}`));
  const assets = await privateDirectory(join(root, 'assets'), true);
  for (const name of ['frps.exe', 'frpc.exe', 'LICENSE']) await writePrivate(join(assets, name), await readFile(join(release, name)));
  await finite(['scp', ...sshOptions.filter(x => x !== '-T'), join(assets, 'frpc.exe'), join(assets, 'LICENSE'), `${target}:${remoteRoot}/`]);
  await finite(remoteCommand(`$sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User; foreach($p in @(${quote(remoteRoot + '/frpc.exe')},${quote(remoteRoot + '/LICENSE')})){ $a=Get-Acl -LiteralPath $p; $a.SetOwner($sid); Set-Acl -LiteralPath $p -AclObject $a }`));
  const fixture = launch(remoteCommand(`& ${quote(remoteBun)} ${quote(remoteRoot + '/scripts/fixtures/cross-pc-mcp.ts')} ${quote(remoteRoot)}; exit $LASTEXITCODE`));
  const readyFixture = z.object({ endpoint: z.string().url(), machine: z.literal(remoteMachine), runtime: z.string() }).passthrough().parse(await fixture.event('fixture-ready'));
  assert(new URL(readyFixture.endpoint).hostname === '127.0.0.1', 'Remote fixture is not loopback-only');
  passed('second-pc-isolated-fixture-ready', { machine: remoteMachine, runtime: readyFixture.runtime });
  const configDirectory = await privateDirectory(join(root, 'config'), true);
  const hostFile = join(configDirectory, 'host.json'), hostState = join(root, 'host-state');
  const asset = { path: join(assets, 'frps.exe'), sha256: digest(await readFile(join(assets, 'frps.exe'))), noticesPath: join(assets, 'LICENSE') };
  await writePrivate(hostFile, Buffer.from(JSON.stringify({ role: 'host', stateDirectory: hostState, asset, development: false, publicOrigin: origin, listenPort: 18080, controlPort: 17000, forwardPorts: [await freePort()], ownerBridgeIds: ['alpha'], identity: { ownerEmail: 'cross-pc@axbridge.invalid', connectorTtlSeconds: 90 }, limits: { maxConcurrent: 8, maxBodyBytes: 65536, maxDurationMs: 30000 } })));
  const local = (init = false) => [process.execPath, resolve('src/main.ts'), 'host', '--config', hostFile, '--secrets-stdin', ...(init ? ['--init'] : [])];
  await launch(local(true), { passphrase, confirmPassphrase: passphrase, ownerPassword: password }).exited(0);
  const host = launch(local(), { passphrase }); await host.event('listening');
  if (ownerLines) {
    console.log(JSON.stringify({ event: 'public-owner-ui-ready', origin, email: 'cross-pc@axbridge.invalid', host: hostname(), connector: remoteMachine }));
    let connector: OwnedChild | undefined;
    const endpoint = origin + '/b/alpha/mcp';
    async function access() {
      const login = await fetch(origin + '/auth/sign-in/email', { method: 'POST', headers: { origin, 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'cross-pc@axbridge.invalid', password }), signal: AbortSignal.timeout(15000) });
      assert(login.ok, 'Isolated probe sign-in failed'); await login.body?.cancel();
      const cookie = login.headers.getSetCookie().map(value => value.split(';')[0]).join('; '); secrets.push(cookie);
      const grant = await fetch(origin + '/owner/access-token', { method: 'POST', headers: { origin, cookie, 'content-type': 'application/json' }, body: '{}', signal: AbortSignal.timeout(15000) });
      const token = z.object({ access_token: z.string() }).passthrough().parse(await boundedJson(grant)).access_token;
      secrets.push(token); return { cookie, token };
    }
    for (;;) {
      const next = await ownerLines.next(); if (next.done || next.value.trim() === 'q') break;
      assert(next.value.length <= 8192, 'Owner UI command exceeded bound');
      const command = z.discriminatedUnion('command', [
        z.object({ command: z.literal('connect'), enrollmentToken: z.string().regex(/^axenr1_[A-Za-z0-9_-]{43}$/) }).strict(),
        z.object({ command: z.literal('probe') }).strict(), z.object({ command: z.literal('checks') }).strict(),
        z.object({ command: z.literal('denied'), status: z.union([z.literal(503), z.literal(410)]) }).strict(),
      ]).parse(JSON.parse(next.value));
      if (command.command === 'connect') {
        assert(!connector, 'Only one proof enrollment is allowed'); secrets.push(command.enrollmentToken);
        const native = await configureConnector(readyFixture.endpoint);
        connector = launch(native(true), { passphrase: connectorPassphrase, confirmPassphrase: connectorPassphrase,
          enrollmentToken: command.enrollmentToken, approvedEndpoint: readyFixture.endpoint });
        const ready = await connector.event('ready');
        passed('public-owner-ui-second-pc-ready', { machine: remoteMachine, generation: ready.generation });
      } else if (command.command === 'probe') {
        const { token } = await access();
        client = new Client({ name: 'public-owner-ui-proof', version: '1.0.0' }, { versionNegotiation: { mode: 'auto' } });
        await client.connect(new StreamableHTTPClientTransport(new URL(endpoint), { authProvider: { token: async () => token } }));
        const result = z.object({ count: z.literal(0), machine: z.literal(remoteMachine), contacts: z.number() }).parse((await client.callTool({ name: 'read_count', arguments: {} }, { timeout: 10000 })).structuredContent);
        await client.close(); client = undefined;
        passed('public-owner-ui-real-second-pc-mcp-read', result);
      } else if (command.command === 'checks') {
        const { cookie } = await access();
        for (const path of ['/owner/bridges', '/owner/enrollments/' + crypto.randomUUID()]) {
          const response = await fetch(origin + path, { signal: AbortSignal.timeout(15000) });
          assert(response.status === 401, 'Anonymous owner API access accepted'); await response.body?.cancel();
        }
        const foreign = await fetch(origin + '/owner/bridges', { method: 'POST', headers: { cookie, origin: 'https://attacker.invalid', 'content-type': 'application/json' },
          body: JSON.stringify({ version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha' }), signal: AbortSignal.timeout(15000) });
        assert(foreign.status === 403, 'Foreign-origin owner mutation accepted'); await foreign.body?.cancel();
        const mcp = await fetch(endpoint, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}', signal: AbortSignal.timeout(15000) });
        assert(mcp.status === 401, 'Anonymous MCP access accepted'); await mcp.body?.cancel();
        passed('public-owner-ui-anonymous-and-foreign-origin-denied');
      } else {
        const { token } = await access();
        const response = await fetch(endpoint, { headers: { authorization: 'Bearer ' + token }, signal: AbortSignal.timeout(15000) });
        assert(response.status === command.status, 'Public bridge denial status mismatch'); await response.body?.cancel();
        if (connector) await connector.exited(1);
        passed('public-owner-ui-access-stopped', { status: command.status });
      }
    }
    await host.stop(); await fixture.stop(true);
    for (const secret of secrets) assert(!diagnostics.join('').includes(secret), 'Secret appeared in child diagnostics');
  } else {
  const login = await fetch(origin + '/auth/sign-in/email', { method: 'POST', headers: { origin, 'content-type': 'application/json' }, body: JSON.stringify({ email: 'cross-pc@axbridge.invalid', password }), signal: AbortSignal.timeout(15000) });
  assert(login.ok, 'Cross-PC owner login failed');
  const loginResult = z.object({ token: z.string() }).passthrough().parse(await login.json()); secrets.push(loginResult.token);
  const cookie = login.headers.getSetCookie().map(value => value.split(';')[0]).join('; '); secrets.push(cookie);
  const grant = await fetch(origin + '/owner/access-token', { method: 'POST', headers: { origin, cookie, 'content-type': 'application/json' }, body: '{}', signal: AbortSignal.timeout(15000) });
  const token = z.object({ access_token: z.string() }).passthrough().parse(await boundedJson(grant)).access_token; secrets.push(token);
  const manage = async (path: string, body: object) => boundedJson(await fetch(origin + path, { method: 'POST', headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(15000) }));
  await manage('/bridges', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha' });
  await manage('/bridges/alpha/publication', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: 1, desiredState: 'published' });
  const invitation = z.object({ enrollmentToken: z.string() }).passthrough().parse(await manage('/enrollments', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', ttlSeconds: 120 })); secrets.push(invitation.enrollmentToken);
  const connectorCommand = await configureConnector(readyFixture.endpoint);
  let connector = launch(connectorCommand(true), { passphrase: connectorPassphrase, confirmPassphrase: connectorPassphrase, enrollmentToken: invitation.enrollmentToken, approvedEndpoint: readyFixture.endpoint });
  const ready = await connector.event('ready');
  client = new Client({ name: 'cross-pc-acceptance', version: '1.0.0' }, { versionNegotiation: { mode: 'auto' } });
  const endpoint = origin + '/b/alpha/mcp';
  await client.connect(new StreamableHTTPClientTransport(new URL(endpoint), { authProvider: { token: async () => token } }));
  const result = (value: unknown) => z.object({ count: z.number(), machine: z.literal(remoteMachine), contacts: z.number() }).parse(value);
  assert((await client.listTools()).tools.some(tool => tool.name === 'commit'), 'Remote MCP discovery failed');
  assert(result((await client.callTool({ name: 'commit', arguments: { id } })).structuredContent).count === 1, 'Remote durable write failed');
  const progress: number[] = [];
  await client.callTool({ name: 'work', arguments: {} }, { onprogress: () => progress.push(Date.now()), timeout: 10000 });
  assert(progress.length >= 3 && progress[0]! + 100 < Date.now(), 'Remote SSE buffered');
  const before = result((await client.callTool({ name: 'read_count', arguments: {} })).structuredContent);
  for (const authorization of ['', 'Bearer invalid-synthetic-credential']) {
    const denied = await fetch(endpoint, { method: 'POST', headers: { authorization, 'content-type': 'application/json' }, body: '{}', signal: AbortSignal.timeout(15000) });
    assert(denied.status === 401, 'Remote unauthorized request accepted'); await denied.body?.cancel();
  }
  const after = result((await client.callTool({ name: 'read_count', arguments: {} })).structuredContent);
  assert(after.contacts === before.contacts + 1 && after.count === 1, 'Denied request reached remote MCP or mutated data');
  passed('actual-second-pc-public-mcp-read-write-sse-and-denial', { host: hostname(), connector: remoteMachine, progressEvents: progress.length });
  await connector.event('ready', Number(ready.generation) + 1);
  assert(result((await client.callTool({ name: 'read_count', arguments: {} })).structuredContent).count === 1, 'Renewal replayed write');
  await connector.stop();
  const unavailable = await fetch(endpoint, { headers: { authorization: 'Bearer ' + token }, signal: AbortSignal.timeout(15000) });
  assert(unavailable.status === 503, 'Stopped remote connector remained ready'); await unavailable.body?.cancel();
  connector = launch(connectorCommand(), { passphrase: connectorPassphrase }); await connector.event('ready');
  assert(result((await client.callTool({ name: 'read_count', arguments: {} })).structuredContent).count === 1, 'Remote reconnect lost data or replayed write');
  await manage('/bridges/alpha/publication', { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: 2, desiredState: 'unpublished' });
  await connector.exited(1);
  const unpublished = await fetch(endpoint, { headers: { authorization: 'Bearer ' + token }, signal: AbortSignal.timeout(15000) });
  assert(unpublished.status === 410, 'Unpublished remote bridge admitted access'); await unpublished.body?.cancel();
  await client.close(); client = undefined; await host.stop(); await fixture.stop(true);
  for (const secret of secrets) assert(!diagnostics.join('').includes(secret), 'Secret appeared in child diagnostics');
  passed('actual-second-pc-renewal-disconnect-reconnect-and-unpublish', { commits: 1 });
  }
} catch (error) {
  console.error(JSON.stringify({ test: 'cross-pc-failure', events: children.map(child => child.events), error: String(error) }));
  throw error;
} finally {
  ownerInput?.close();
  await client?.close().catch(() => {});
  const failures: unknown[] = [];
  for (const handle of children.reverse()) {
    if (handle.child.exitCode !== null || handle.child.signalCode !== null) continue;
    try { await handle.stop(handle.events.some(event => event.event === 'fixture-ready')); } catch (error) { failures.push(error); }
  }
  await Bun.sleep(1000);
  if (remoteRoot) {
    try { await finite(remoteCommand(`$r=${quote(remoteRoot)}; $pending=Get-ChildItem -LiteralPath ($r+'/connector-state/native-owned') -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^frpc-.*\.(json|jwt)$' }; if($pending){throw 'Owned native cleanup pending; preserving remote state'}; Remove-Item -LiteralPath $r -Recurse -Force`)); }
    catch (error) { failures.push(error); }
  }
  await rm(root, { recursive: true, force: true });
  console.log(JSON.stringify({ test: 'cross-pc-cleanup', temporaryStateRemoved: failures.length === 0 }));
  if (failures.length) throw new AggregateError(failures, 'Owned cross-PC cleanup failed');
}
