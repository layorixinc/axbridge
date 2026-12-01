import { createServer, createConnection } from 'node:net';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { Subprocess } from 'bun';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import type { BridgeRegistration } from '../src/bridge/model';
import { createCredentialAuthority } from '../src/identity/authority';
import { credentialPrincipalId } from '../src/identity/records';
import { openCredentialStore } from '../src/storage/credential-store';
import { createFrpAdmission, frpProxyName, type FrpReservation } from '../src/tunnel/admission';
import { FRP_HOOK_OPERATIONS, startFrpHookServer } from '../src/tunnel/frp-hook';

const engineIndex = process.argv.indexOf('--frp-dir');
if (engineIndex < 0 || !process.argv[engineIndex + 1]) throw new Error('Pass --frp-dir with verified frp 0.72.0 binaries');
const engine = resolve(process.argv[engineIndex + 1]), extension = process.platform === 'win32' ? '.exe' : '';
const onlyIndex = process.argv.indexOf('--only');
const selected = onlyIndex >= 0 ? process.argv[onlyIndex + 1]?.split(',') : undefined;
const stageNames = ['invalid-credentials', 'scope-denials', 'session-token-substitution', 'generation-reconnect', 'expiry', 'revocation', 'hook-outage'];
if (onlyIndex >= 0 && (!selected?.length || selected.some(name => !stageNames.includes(name)))) throw new Error('Unknown --only stage');
const directory = await mkdtemp(join(tmpdir(), 'axbridge-frp-admission-'));
const children: Subprocess[] = [], closers: Array<() => Promise<void>> = [], logs = new Map<string, string>();
const tokens = new Map<string, string>(), failures: string[] = [], executed: string[] = [];
const cleanupAbort = new AbortController();
function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
async function until(check: () => boolean | Promise<boolean>, what: string, timeout = 10_000) {
  // Real native integration: wait for actual process/network/callback outcomes with a finite deadline.
  const end = Date.now() + timeout;
  while (!await check()) { if (Date.now() >= end) throw new Error('Timeout: ' + what); await Bun.sleep(25); }
}
async function freePort(): Promise<number> {
  const server = createServer(), bound = Promise.withResolvers<void>(); server.once('error', bound.reject);
  server.listen(0, '127.0.0.1', bound.resolve); await bound.promise;
  const address = server.address(); assert(address && typeof address !== 'string', 'missing test port');
  await new Promise<void>(resolve => server.close(() => resolve())); return address.port;
}
async function portClosed(port: number): Promise<boolean> {
  return new Promise(resolve => {
    const socket = createConnection({ host: '127.0.0.1', port });
    socket.once('connect', () => { socket.destroy(); resolve(false); });
    socket.once('error', () => { socket.destroy(); resolve(true); });
  });
}
async function bounded<T>(promise: Promise<T>, ms: number): Promise<T> {
  const deadline = Promise.withResolvers<T>(); const timer = setTimeout(() => deadline.reject(new Error('Native flow did not terminate')), ms);
  try { return await Promise.race([promise, deadline.promise]); } finally { clearTimeout(timer); }
}
function launch(label: string, exe: string, config: string) {
  const process = Bun.spawn([join(engine, exe + extension), '-c', config], { stdout: 'pipe', stderr: 'pipe' }); children.push(process);
  for (const stream of [process.stdout, process.stderr]) void (async () => {
    const decoder = new TextDecoder(); for await (const chunk of stream) logs.set(label, ((logs.get(label) ?? '') + decoder.decode(chunk)).slice(-12000));
  })();
  return process;
}
async function stop(process: Subprocess | undefined) {
  if (!process) return;
  if (process.exitCode === null && process.signalCode === null) process.kill();
  await process.exited;
}
async function stage(name: string, run: () => Promise<void>) {
  if (selected && !selected.includes(name)) return;
  executed.push(name);
  try { await run(); console.log(JSON.stringify({ test: name, passed: true })); }
  catch (error) { failures.push(name); console.error(JSON.stringify({ test: name, passed: false, error: String(error) })); }
}

try {
  const controlPort = await freePort(), alphaPort = await freePort(), betaPort = await freePort();
  const contacts = { alpha: 0, beta: 0 };
  const app = (id: 'alpha' | 'beta') => {
    const server = Bun.serve({ hostname: '127.0.0.1', port: 0, idleTimeout: 0, fetch(request) {
      contacts[id]++;
      if (new URL(request.url).pathname === '/hold') return new Response(new ReadableStream({
        start(controller) { controller.enqueue(new TextEncoder().encode('data: private-fixture\n\n')); },
      }), { headers: { 'content-type': 'text/event-stream' } });
      return Response.json({ resource: id + '-private-resource' });
    } });
    closers.push(async () => { await server.stop(true); }); return server.port!;
  };
  const alphaLocal = app('alpha'), betaLocal = app('beta');
  const keys = await generateKeyPair('RS256', { extractable: true });
  const jwk = { ...await exportJWK(keys.publicKey), kid: 'test-key', alg: 'RS256', use: 'sig' };
  let issuer = '';
  const discovery = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === '/.well-known/openid-configuration') return Response.json({ issuer, jwks_uri: issuer + '/jwks', id_token_signing_alg_values_supported: ['RS256'] });
    if (path === '/jwks') return Response.json({ keys: [jwk] });
    return new Response(null, { status: 404 });
  } });
  issuer = `http://127.0.0.1:${discovery.port}`;
  closers.push(async () => { await discovery.stop(true); });
  const records = new Map([
    ['a', { owner: 'owner-a', subject: 'connector-a', bridge: 'alpha' }],
    ['b', { owner: 'owner-b', subject: 'connector-b', bridge: 'beta' }],
    ['expired-later', { owner: 'owner-a', subject: 'connector-a', bridge: 'alpha' }],
    ['expired-now', { owner: 'owner-a', subject: 'connector-a', bridge: 'alpha' }],
  ]);
  const store = openCredentialStore(join(directory, 'credentials.sqlite'));
  const owner = (subject: string) => ({ issuer: 'https://owner.example', subject });
  for (const [id, record] of records) store.register({ credentialId: id, issuer, subject: record.subject, tokenId: id,
    owner: owner(record.owner), use: 'connector', audience: 'axbridge-native-test', capabilities: ['connector:connect'],
    bridgeIds: [record.bridge], expiresAt: Date.now() + 600_000 });
  closers.push(async () => { store.close(); });
  const mint = async (id: string, seconds = 120) => {
    const record = records.get(id)!;
    const token = await new SignJWT({ scope: 'connector:connect' }).setProtectedHeader({ alg: 'RS256', kid: jwk.kid, typ: 'at+jwt' }).setIssuer(issuer)
      .setAudience('axbridge-native-test').setSubject(record.subject).setJti(id).setIssuedAt()
      .setExpirationTime(Math.floor(Date.now() / 1000) + seconds).sign(keys.privateKey);
    tokens.set(id, token); await writeFile(join(directory, id + '.jwt'), token, { mode: 0o600 }); return token;
  };
  await mint('a'); await mint('b');
  const credentials = createCredentialAuthority({ store, allowLoopbackHttp: true, sweepIntervalMs: 50,
    trust: [{ use: 'connector', issuer, audience: 'axbridge-native-test', jwksUrl: issuer + '/jwks', algorithms: ['RS256'] }] });
  closers.push(async () => { credentials.close(); });
  const bridges = new Map<string, BridgeRegistration>([
    ['alpha', { id: 'alpha', ownerId: credentialPrincipalId(owner('owner-a')), connectorId: 'connector-a', desiredState: 'published', revision: 1 }],
    ['beta', { id: 'beta', ownerId: credentialPrincipalId(owner('owner-b')), connectorId: 'connector-b', desiredState: 'published', revision: 1 }],
  ]);
  const reservations = new Map<string, FrpReservation>([
    ['alpha', { credentialId: 'a', assignment: { bridgeId: 'alpha', connectorId: 'connector-a', bridgeRevision: 1, generation: 1, forwardPort: alphaPort }, invalidated: new AbortController().signal }],
    ['beta', { credentialId: 'b', assignment: { bridgeId: 'beta', connectorId: 'connector-b', bridgeRevision: 1, generation: 1, forwardPort: betaPort }, invalidated: new AbortController().signal }],
  ]);
  const hook = startFrpHookServer({ port: 0, maxSessions: 8, maxProxiesPerSession: 2, requestTimeoutMs: 1000, credentials,
    admission: createFrpAdmission({ bridges: { get: id => bridges.get(id) ?? null }, reservations: { get: id => reservations.get(id) ?? null } }),
  });
  closers.push(() => hook.close());
  const hookUrl = new URL(hook.url);
  const serverConfig = join(directory, 'frps.toml');
  await writeFile(serverConfig, `bindAddr="127.0.0.1"\nbindPort=${controlPort}\nproxyBindAddr="127.0.0.1"\ntransport.tls.force=false\ntransport.heartbeatTimeout=30\nuserConnTimeout=1\nmaxPortsPerClient=2\nallowPorts=[{single=${alphaPort}},{single=${betaPort}}]\nauth.method="oidc"\nauth.additionalScopes=["HeartBeats","NewWorkConns"]\nauth.oidc.issuer=${JSON.stringify(issuer)}\nauth.oidc.audience="axbridge-native-test"\nauth.oidc.skipExpiryCheck=false\nauth.oidc.skipIssuerCheck=false\ndetailedErrorsToClient=false\nlog.to="console"\nlog.disablePrintColor=true\n[[httpPlugins]]\nname="axbridge-admission"\naddr=${JSON.stringify(hookUrl.host)}\npath="/handler"\nops=${JSON.stringify(FRP_HOOK_OPERATIONS)}\n`, { mode: 0o600 });
  launch('frps', 'frps', serverConfig);
  await until(() => logs.get('frps')?.includes('started successfully') ?? false, 'native frps OIDC startup');
  let serial = 0;
  const client = async (id: string, credential: string, overrides: Record<string, string | number> = {}, heartbeat = 10) => {
    const assignment = reservations.get(id)!.assignment;
    const metadata = { bridge: id, connector: assignment.connectorId, generation: assignment.generation, revision: assignment.bridgeRevision, ...overrides };
    const label = 'frpc-' + (++serial), config = join(directory, label + '.toml');
    await writeFile(config, `serverAddr="127.0.0.1"\nserverPort=${controlPort}\nloginFailExit=true\nauth.method="oidc"\nauth.additionalScopes=["HeartBeats","NewWorkConns"]\nauth.oidc.tokenSource.type="file"\nauth.oidc.tokenSource.file.path=${JSON.stringify(join(directory, credential + '.jwt'))}\ntransport.protocol="websocket"\ntransport.tls.enable=false\ntransport.poolCount=0\ntransport.heartbeatInterval=${heartbeat}\ntransport.heartbeatTimeout=${heartbeat + 5}\nlog.to="console"\nlog.disablePrintColor=true\n[[proxies]]\nname=${JSON.stringify(String(overrides.name ?? frpProxyName(id, Number(metadata.generation))))}\ntype=${JSON.stringify(String(overrides.type ?? 'tcp'))}\nlocalIP="127.0.0.1"\nlocalPort=${id === 'alpha' ? alphaLocal : betaLocal}\nremotePort=${Number(overrides.port ?? assignment.forwardPort)}\n${overrides.group ? 'loadBalancer.group="shared"\nloadBalancer.groupKey="shared"\n' : ''}metadatas.axbridge_bridge_id=${JSON.stringify(String(metadata.bridge))}\nmetadatas.axbridge_connector_id=${JSON.stringify(String(metadata.connector))}\nmetadatas.axbridge_generation=${JSON.stringify(String(metadata.generation))}\nmetadatas.axbridge_revision=${JSON.stringify(String(metadata.revision))}\n`, { mode: 0o600 });
    return { process: launch(label, 'frpc', config), label };
  };
  const read = async (id: 'alpha' | 'beta') => {
    const response = await fetch(`http://127.0.0.1:${id === 'alpha' ? alphaPort : betaPort}/resource`, { headers: { connection: 'close' }, signal: AbortSignal.timeout(2000) });
    assert(response.ok, 'native forward failed'); const body = await response.json() as { resource?: string };
    assert(body.resource === id + '-private-resource', 'wrong owner application reached');
  };
  const denyData = async (id: 'alpha' | 'beta') => {
    const before = contacts[id]; let reached = false;
    try { const r = await fetch(`http://127.0.0.1:${id === 'alpha' ? alphaPort : betaPort}/resource`, { headers: { connection: 'close' }, signal: AbortSignal.timeout(2000) }); reached = r.ok; await r.body?.cancel(); } catch { /* Expected native denial closes the TCP exchange. */ }
    assert(!reached && contacts[id] === before, 'denied connection reached upstream');
  };
  let beta = await client('beta', 'b', {}, 1);
  await until(() => logs.get(beta.label)?.includes('start proxy success') ?? false, 'beta native binding'); await read('beta');
  let alpha = await client('alpha', 'a');
  await until(() => logs.get(alpha.label)?.includes('start proxy success') ?? false, 'alpha native binding'); await read('alpha');
  console.log(JSON.stringify({ test: 'native-oidc-ws-owner-bindings', passed: true, frpsPid: children[0].pid, connectorPids: [alpha.process.pid, beta.process.pid] }));
  const stopAlpha = async () => { await stop(alpha?.process); await until(() => portClosed(alphaPort), 'old alpha native binding released'); };
  const readyAlpha = async (credential = 'a', heartbeat = 10) => {
    alpha = await client('alpha', credential, {}, heartbeat);
    await until(() => logs.get(alpha.label)?.includes('start proxy success') ?? false, 'alpha native binding'); await read('alpha');
  };
  await stage('invalid-credentials', async () => {
    const parts = tokens.get('a')!.split('.');
    parts[2] = (parts[2][0] === 'A' ? 'B' : 'A') + parts[2].slice(1);
    tokens.set('invalid', parts.join('.'));
    await writeFile(join(directory, 'invalid.jwt'), tokens.get('invalid')!, { mode: 0o600 });
    // This expired JWT has a registered immutable catalog record; it is not merely unknown.
    await mint('expired-now', -5);
    for (const credential of ['invalid', 'expired-now']) {
      const before = hook.decisionCount('Login', false), rejected = await client('alpha', credential);
      try {
        await until(() => hook.decisionCount('Login', false) > before, 'invalid signed credential denied');
        await bounded(rejected.process.exited, 5000);
        assert(rejected.process.exitCode !== 0, 'native client accepted invalid login');
      } finally { await stop(rejected.process); }
    }
    await read('alpha'); await read('beta');
  });
  await stage('scope-denials', async () => {
    await stopAlpha(); await stop(beta.process);
    await until(() => portClosed(betaPort), 'beta port free before ownership attacks');
    const cases: Array<Record<string, string | number>> = [{ bridge: 'beta', connector: 'connector-b', port: betaPort, name: frpProxyName('beta', 1) },
      { port: betaPort }, { connector: 'connector-b' }, { revision: 2 }, { type: 'udp' }, { group: 'shared' }];
    for (const overrides of cases) {
      const before = hook.decisionCount('NewProxy', false), beforeContacts = contacts.beta;
      const attacker = await client('alpha', 'a', overrides);
      try {
        await until(() => hook.decisionCount('NewProxy', false) > before
          && Boolean(logs.get(attacker.label)?.includes('start error')), 'native hook denied forged assignment');
        await denyData(Number(overrides.port ?? alphaPort) === betaPort ? 'beta' : 'alpha');
      }
      finally { await stop(attacker.process); }
      assert(contacts.beta === beforeContacts, 'spoofed assignment touched beta');
    }
    beta = await client('beta', 'b', {}, 1);
    await until(() => logs.get(beta.label)?.includes('start proxy success') ?? false, 'beta binding after attacks');
    await read('beta');
    await readyAlpha();
  });
  await stage('session-token-substitution', async () => {
    // Both subjects have native logins. A valid B token must still not authenticate A's work session.
    await stopAlpha();
    alpha = await client('alpha', 'a');
    await until(() => logs.get(alpha.label)?.includes('start proxy success') ?? false, 'fresh alpha binding');
    const before = hook.decisionCount('NewWorkConn', false);
    await writeFile(join(directory, 'a.jwt'), tokens.get('b')!);
    try {
      // frp completes poolCount=0 to 1. Consume any A-authenticated prefill;
      // it is not a newly B-authenticated work connection.
      for (let i = 0; i < 2 && hook.decisionCount('NewWorkConn', false) === before; i++) {
        let response: Response | undefined;
        try { response = await fetch(`http://127.0.0.1:${alphaPort}/resource`, { headers: { connection: 'close' }, signal: AbortSignal.timeout(2000) }); }
        catch { /* A denied replacement has no HTTP response. */ }
        if (response) {
          assert(response.ok, 'unexpected prefill HTTP failure');
          const body = await response.json() as { resource?: string };
          assert(body.resource === 'alpha-private-resource', 'prefill reached the wrong owner');
        }
      }
      await until(() => hook.decisionCount('NewWorkConn', false) > before, 'cross-session native work token rejected');
      await denyData('alpha');
    } finally { await writeFile(join(directory, 'a.jwt'), tokens.get('a')!); }
    await read('beta'); await stopAlpha(); await readyAlpha();
  });
  await stage('generation-reconnect', async () => {
    const old = reservations.get('alpha')!;
    reservations.set('alpha', { ...old, assignment: { ...old.assignment, generation: 2 } });
    await denyData('alpha'); await stopAlpha();
    const before = hook.decisionCount('NewProxy', false);
    const stale = await client('alpha', 'a', { generation: 1, name: frpProxyName('alpha', 1) });
    try { await until(() => hook.decisionCount('NewProxy', false) > before, 'stale reconnect denied'); }
    finally { await stop(stale.process); }
    await readyAlpha(); await read('beta');
  });
  const heldFlow = async () => {
    const response = await fetch(`http://127.0.0.1:${alphaPort}/hold`, { headers: { connection: 'close' }, signal: cleanupAbort.signal });
    assert(response.ok, 'held native flow failed'); const reader = response.body!.getReader(); await reader.read();
    return () => bounded(reader.read().then(value => value.done, () => true), 10_000);
  };
  await stage('expiry', async () => {
    await stopAlpha(); await mint('expired-later', 5);
    const current = reservations.get('alpha')!; reservations.set('alpha', { ...current, credentialId: 'expired-later' });
    await readyAlpha('expired-later', 1); const end = await heldFlow();
    assert(await end(), 'expired native control did not close active flow'); await denyData('alpha'); await read('beta');
    await stopAlpha(); reservations.set('alpha', current); await readyAlpha();
  });
  await stage('revocation', async () => {
    await stopAlpha(); await readyAlpha('a', 1); const end = await heldFlow();
    credentials.revoke('a');
    assert(await end(), 'revoked native control did not close active flow'); await denyData('alpha'); await read('beta');
  });
  await stage('hook-outage', async () => {
    await hook.close(); await denyData('beta');
  });
  console.log(JSON.stringify({ test: 'summary', passed: failures.length === 0, executed, failures, localOnly: true, testOnlyIssuer: true }));
  if (failures.length) process.exitCode = 1;
} catch (error) {
  console.error(String(error));
  console.error(JSON.stringify(Object.fromEntries([...logs].map(([label, value]) => {
    for (const token of tokens.values()) value = value.replaceAll(token, '<redacted>'); return [label, value];
  }))));
  process.exitCode = 1;
} finally {
  cleanupAbort.abort();
  await Promise.all(children.map(stop));
  for (const close of closers.reverse()) await close();
  await rm(directory, { recursive: true, force: true });
  console.log(JSON.stringify({ test: 'cleanup', temporaryCredentialsAndConfigsRemoved: true }));
}
