// Opt-in, isolated public/second-PC verification. No DNS, Tunnel, firewall or installed-runtime mutations.
import { parseArgs } from 'node:util';
import { createInterface } from 'node:readline';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir, hostname } from 'node:os';
import { join, resolve } from 'node:path';
import * as z from 'zod/v4';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { privateDirectory, writePrivate } from '../src/secrets/vault-files';
import { digest } from '../src/runtime/assets';
import { freePort, portClosed, until } from '../src/tunnel/native-http';
const { values } = parseArgs({ args: process.argv.slice(2), strict: true, options: { 'allow-public-test': { type: 'boolean' }, executable: { type: 'string' }, fixture: { type: 'string' }, ssh: { type: 'string' } } });
if (!values['allow-public-test'] || !values.executable || !values.fixture || !values.ssh || !/^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$/.test(values.ssh)) throw new Error('Explicit public opt-in, executable, fixture and approved SSH target required');
const input = createInterface({ input: process.stdin, crlfDelay: Infinity }), lines = input[Symbol.asyncIterator]();
const first = await lines.next(); if (first.done) throw new Error('Private stdin packet required');
const packet = z.object({ passphrase: z.string().min(12).max(128), ownerPassword: z.string().min(12).max(128) }).strict().parse(JSON.parse(first.value));
const root = await mkdtemp(join(tmpdir(), 'axbridge-guided-public-')), origin = 'https://axbridge.axsdk.ai', target = values.ssh;
const sshOptions = ['-T', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no'];
const quote = (value: string) => "'" + value.replaceAll("'", "''") + "'";
const remoteCommand = (code: string) => ['ssh', ...sshOptions, target, 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' + Buffer.from("$ErrorActionPreference='Stop'; " + code, 'utf16le').toString('base64')];
async function finite(command: string[]) {
 const child = Bun.spawn(command, { stdin: 'ignore', stdout: 'pipe', stderr: 'pipe' });
 const result = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
 if (result[2] !== 0) throw new Error('Verification command failed: ' + result[1].slice(-500)); return result[0].trim();
}
type Event = Record<string, unknown> & { event: string };
function launch(command: string[], secret?: object) {
 const child = Bun.spawn(command, { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe' }), events: Event[] = [], listeners = new Set<() => void>(); let error = '';
 const collected = Promise.all([(async () => { let pending = ''; for await (const b of child.stdout) { pending += new TextDecoder().decode(b); let i: number;
  while ((i = pending.indexOf('\n')) !== -1) { const line = pending.slice(0, i); pending = pending.slice(i + 1); if (!line.trim()) continue;
   try { const item = JSON.parse(line); if (typeof item.event === 'string') { events.push(item); if (events.length > 500) events.shift(); for (const notify of listeners) notify(); } } catch { /* Non-JSON process diagnostics stay out of routine output. */ }
  }
 } })(), (async () => { for await (const b of child.stderr) error = (error + new TextDecoder().decode(b)).slice(-4000); })()]);
 if (secret) { child.stdin.write(JSON.stringify(secret) + '\n'); child.stdin.flush(); }
 function send(value: string) { child.stdin.write(value + '\n'); child.stdin.flush(); }
 async function event(name: string, after = 0, timeout = 150000): Promise<Event> {
  return new Promise((resolve, reject) => { const timer = setTimeout(() => { cleanup(); reject(new Error('Event deadline: ' + name)); }, timeout);
   function cleanup() { clearTimeout(timer); listeners.delete(check); }
   function check() { const found = events.slice(after).find(e => e.event === name); if (found) { cleanup(); resolve(found); } else if (child.exitCode !== null) { cleanup(); reject(new Error('Process exited before ' + name)); } }
   listeners.add(check); void child.exited.then(check); check();
  });
 }
 async function exit(expected = 0) { const code = await child.exited; await collected; if (code !== expected) throw new Error('Owned process exit: ' + code + ' ' + error.replaceAll(packet.ownerPassword, '[redacted]').replaceAll(packet.passphrase, '[redacted]')); }
 async function stop() { if (child.exitCode === null) send('q'); await exit(); }
 return { child, events, event, send, stop, exit };
}
let remoteRoot: string | undefined, setup: ReturnType<typeof launch> | undefined, fixture: ReturnType<typeof launch> | undefined, host: ReturnType<typeof launch> | undefined;
let forward: ReturnType<typeof Bun.spawn> | undefined, launcherFile: string | undefined, remoteMachine = '';
const active = new Set<ReturnType<typeof launch>>();
let cookie = '', accessToken = '', accessUntil = 0;
async function owner(path: string, body?: object) {
 if (!cookie) { const response = await fetch(origin + '/auth/sign-in/email', { method: 'POST', headers: { origin, 'content-type': 'application/json' }, body: JSON.stringify({ email: 'guided-public@axbridge.invalid', password: packet.ownerPassword }), signal: AbortSignal.timeout(20000) });
  if (!response.ok) throw new Error('Owner sign-in failed'); cookie = response.headers.getSetCookie().map(v => v.split(';')[0]).join('; '); await response.body?.cancel(); }
 const response = await fetch(origin + path, { method: body ? 'POST' : 'GET', headers: { origin, cookie, 'content-type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}), signal: AbortSignal.timeout(20000) });
 const result = await response.json() as Record<string, unknown>; if (!response.ok) throw new Error('Owner request rejected: ' + response.status); return result;
}
async function grant() { if (Date.now() < accessUntil) return accessToken; const value = await owner('/owner/access-token', {}); accessToken = z.string().parse(value.access_token); accessUntil = Date.now() + 45000; return accessToken; }
async function startSetup() {
 setup = launch(remoteCommand(`& ${quote(remoteRoot! + '/axbridge.exe')} setup --directory ${quote(remoteRoot! + '/setup')} --no-open; exit $LASTEXITCODE`)); active.add(setup);
 const info = z.object({ origin: z.url(), launcherFile: z.string() }).parse(await setup.event('setup_ready'));
 const url = new URL(info.origin), port = Number(url.port);
 if (url.hostname !== '127.0.0.1' || !port || !info.launcherFile.replaceAll('\\', '/').startsWith(remoteRoot! + '/setup/open-setup-')) throw new Error('Unapproved remote setup listener');
 if (!await portClosed(port)) throw new Error('Setup forwarding port already occupied');
 forward = Bun.spawn(['ssh', ...sshOptions, '-N', '-L', `127.0.0.1:${port}:127.0.0.1:${port}`, '-o', 'ExitOnForwardFailure=yes', target], { stdin: 'ignore', stdout: 'ignore', stderr: 'pipe' });
 await until(async () => !await portClosed(port), new AbortController().signal, 15000);
 const bootstrap = await finite(remoteCommand(`[System.IO.File]::ReadAllText(${quote(info.launcherFile)})`));
 launcherFile = join(root, 'bootstrap-' + crypto.randomUUID() + '.html'); await writePrivate(launcherFile, Buffer.from(bootstrap));
 console.log(JSON.stringify({ event: 'wizard_ready', setupOrigin: info.origin, launcherFile, machine: remoteMachine }));
}
async function stopSetup() {
 if (setup) { await setup.stop(); active.delete(setup); setup = undefined; }
 if (forward) { forward.kill(); await forward.exited; forward = undefined; }
 if (launcherFile) { await rm(launcherFile, { force: true }); launcherFile = undefined; }
}
try {
 if (!await portClosed(18080) || !await portClosed(17000)) throw new Error('Existing public ingress listeners will not be stopped');
 const name = 'axbridge-guided-public-' + crypto.randomUUID();
 const remote = z.object({ root: z.string(), machine: z.string() }).parse(JSON.parse(await finite(remoteCommand(`$r=Join-Path $env:TEMP ${quote(name)}; New-Item -ItemType Directory -Path $r | Out-Null; @{root=$r;machine=$env:COMPUTERNAME} | ConvertTo-Json -Compress`))));
 remoteRoot = remote.root.replaceAll('\\', '/'); remoteMachine = remote.machine;
 if (!remoteRoot.endsWith('/' + name) || remoteMachine.toLowerCase() === hostname().toLowerCase()) throw new Error('Second-PC identity/path mismatch');
 for (const [file, destination] of [[resolve(values.executable), 'axbridge.exe'], [resolve(values.fixture), 'fixture.exe']] as const) {
  await finite(['scp', ...sshOptions.filter(v => v !== '-T'), file, `${target}:${remoteRoot}/${destination}`]);
  const expected = digest(await readFile(file)); await finite(remoteCommand(`if((Get-FileHash -Algorithm SHA256 -LiteralPath ${quote(remoteRoot + '/' + destination)}).Hash.ToLowerInvariant() -ne ${quote(expected)}){throw 'Transferred executable digest mismatch'}`));
 }
 fixture = launch(remoteCommand(`& ${quote(remoteRoot + '/fixture.exe')}; exit $LASTEXITCODE`)); active.add(fixture);
 const app = await fixture.event('fixture_ready'); if (app.machine !== remoteMachine) throw new Error('Fixture machine identity mismatch');
 const configDirectory = await privateDirectory(join(root, 'config'), true), configFile = join(configDirectory, 'host.json');
 const ports = [await freePort(), await freePort(), await freePort(), await freePort(), await freePort(), await freePort()];
 await writePrivate(configFile, Buffer.from(JSON.stringify({ role: 'host', stateDirectory: join(root, 'host-state'), development: false, publicOrigin: origin, listenPort: 18080, controlPort: 17000,
  forwardPorts: ports, ownerBridgeIds: ['alpha', 'beta'], identity: { ownerEmail: 'guided-public@axbridge.invalid', connectorTtlSeconds: 120, agentTtlSeconds: 90 }, limits: { maxConcurrent: 16, maxBodyBytes: 1048576, maxDurationMs: 120000 } })));
 const hostArgs = [resolve(values.executable), 'host', '--config', configFile, '--secrets-stdin'];
 const initialize = launch([...hostArgs, '--init'], { passphrase: packet.passphrase, confirmPassphrase: packet.passphrase, ownerPassword: packet.ownerPassword }); await initialize.exit();
 host = launch(hostArgs, { passphrase: packet.passphrase }); active.add(host); await host.event('listening');
 const discovery = await fetch(origin + '/auth/.well-known/openid-configuration', { signal: AbortSignal.timeout(20000) }); if (!discovery.ok) throw new Error('Public host discovery failed'); await discovery.body?.cancel();
 console.log(JSON.stringify({ ...app, event: 'public_guided_ready', origin, tunnelOrigin: 'https://connect-axbridge.axsdk.ai', email: 'guided-public@axbridge.invalid', eventSource: 'second-pc-compiled-fixture' }));
 await startSetup();
 for await (const line of lines) {
  if (line.trim() === 'q') break;
  const command = z.object({ command: z.enum(['receipt', 'restart_setup', 'probe', 'call', 'denied']), bridge: z.enum(['alpha', 'beta']).optional(), expected: z.array(z.string()).optional(), name: z.string().optional(), args: z.record(z.string(), z.unknown()).optional() }).strict().parse(JSON.parse(line));
  if (command.command === 'restart_setup') { await stopSetup(); await startSetup(); continue; }
  if (command.command === 'receipt') { const offset = fixture.events.length; fixture.send('receipt'); console.log(JSON.stringify(await fixture.event('fixture_receipt', offset))); continue; }
  const bridge = command.bridge ?? 'alpha';
  if (command.command === 'denied') { const response = await fetch(origin + '/b/' + bridge + '/mcp', { method: 'POST', headers: { authorization: 'Bearer ' + await grant(), 'content-type': 'application/json', accept: 'application/json,text/event-stream' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }), signal: AbortSignal.timeout(15000) });
   await response.body?.cancel(); if (response.ok) throw new Error('Expected closed route remained usable'); console.log(JSON.stringify({ event: 'public_route_denied', bridge, status: response.status })); continue; }
  const client = new Client({ name: 'guided-public-verifier', version: '1' }, { versionNegotiation: { mode: 'legacy' } });
  try {
   await client.connect(new StreamableHTTPClientTransport(new URL(origin + '/b/' + bridge + '/mcp'), { requestInit: { headers: { authorization: 'Bearer ' + await grant() } } }));
   if (command.command === 'probe') { const tools = (await client.listTools()).tools.map(t => t.name).sort(); if (command.expected && JSON.stringify(tools) !== JSON.stringify([...command.expected].sort())) throw new Error('Reviewed tool discovery mismatch'); console.log(JSON.stringify({ event: 'public_tools', bridge, tools })); }
   else { let result: unknown; try { result = await client.callTool({ name: command.name!, arguments: command.args ?? {} }); } catch (e) { result = { isError: true, transport: e instanceof Error ? e.message.slice(0, 200) : 'unknown' }; }
    console.log(JSON.stringify({ event: 'public_call', bridge, name: command.name, result })); }
  } catch (e) {
   // A failed public session is evidence for this command only; the harness and owned processes continue.
   console.log(JSON.stringify({ event: 'public_session_failed', bridge, command: command.command, reason: e instanceof Error ? e.message.slice(0, 300) : 'unknown' }));
  } finally { await client.close(); }
 }
} finally {
 input.close(); const failures: unknown[] = [];
 try { await stopSetup(); } catch (e) { failures.push(e); }
 for (const child of [...active].reverse()) try { await child.stop(); active.delete(child); } catch (e) { failures.push(e); }
 if (remoteRoot && !failures.length) try { await finite(remoteCommand(`Remove-Item -LiteralPath ${quote(remoteRoot)} -Recurse -Force`)); } catch (e) { failures.push(e); }
 const listenersClosed = await portClosed(18080) && await portClosed(17000);
 if (!failures.length && listenersClosed) await rm(root, { recursive: true, force: true });
 console.log(JSON.stringify({ event: 'public_guided_cleanup', listenersClosed, resourcesRemoved: failures.length === 0 }));
 if (failures.length || !listenersClosed) throw new Error('Owned public guided cleanup incomplete');
}
