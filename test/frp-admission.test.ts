import { afterEach, expect, test } from 'bun:test';
import type { BridgeRegistration } from '../src/bridge/model';
import type { CredentialLease, PresentedCredential } from '../src/identity/credentials';
import { createFrpAdmission, frpProxyName, type FrpReservation } from '../src/tunnel/admission';
import { startFrpHookServer } from '../src/tunnel/frp-hook';

const cleanup: Array<() => Promise<void>> = [];
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close(); });
interface UserContext { user: string; run_id: string; metas: Record<string, string> }
interface HookReply { reject: boolean; content?: Record<string, unknown> }

async function fixture(maxSessions = 4, requestTimeoutMs = 1000) {
  const revoked = new AbortController(), reservationRevoked = new AbortController();
  const registrations = new Map<string, BridgeRegistration>([
    ['alpha', { id: 'alpha', ownerId: 'owner-a', connectorId: 'connector-a', desiredState: 'published', revision: 1 }],
    ['beta', { id: 'beta', ownerId: 'owner-b', connectorId: 'connector-b', desiredState: 'published', revision: 1 }],
  ]);
  const reservations = new Map<string, FrpReservation>([
    ['alpha', { credentialId: 'credential-a', assignment: { bridgeId: 'alpha', connectorId: 'connector-a', bridgeRevision: 1, generation: 1, forwardPort: 41001 }, invalidated: reservationRevoked.signal }],
    ['beta', { credentialId: 'credential-b', assignment: { bridgeId: 'beta', connectorId: 'connector-b', bridgeRevision: 1, generation: 1, forwardPort: 41002 }, invalidated: new AbortController().signal }],
  ]);
  const a: CredentialLease = { credentialId: 'credential-a', principal: { id: 'owner-a' }, use: 'connector', capabilities: ['connector:connect'], bridgeIds: ['alpha'], expiresAt: Date.now() + 60_000, revoked: revoked.signal };
  const b: CredentialLease = { ...a, credentialId: 'credential-b', principal: { id: 'owner-b' }, bridgeIds: ['beta'], revoked: new AbortController().signal };
  const credentials = new Map([['a', a], ['b', b]]);
  let verifier: ((input: PresentedCredential) => Promise<CredentialLease | null>) | undefined;
  const policy = createFrpAdmission({
    bridges: { get: id => registrations.get(id) ?? null },
    reservations: { get: id => reservations.get(id) ?? null },
  });
  const hook = startFrpHookServer({
    port: 0, maxSessions, maxProxiesPerSession: 4, requestTimeoutMs, admission: policy,
    credentials: { verify: async input => verifier ? verifier(input) : input.use === 'connector' ? credentials.get(input.token) ?? null : null },
  });
  cleanup.push(() => hook.close());
  const post = async (op: string, content: object): Promise<HookReply> => {
    const response = await fetch(hook.url + '?version=0.1.0&op=' + op, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ version: '0.1.0', op, content }),
    });
    return response.json() as Promise<HookReply>;
  };
  const login = async (token = 'a', run_id = ''): Promise<UserContext> => {
    const reply = await post('Login', { privilege_key: token, run_id, user: 'untrusted-user' });
    expect(reply.reject).toBe(false);
    const content = reply.content!;
    return { user: content.user as string, run_id: content.run_id as string, metas: content.metas as Record<string, string> };
  };
  const proxy = (user: UserContext, id = 'alpha', extra: Record<string, unknown> = {}) => {
    const assignment = reservations.get(id)!.assignment;
    return post('NewProxy', {
      user, proxy_name: frpProxyName(id, assignment.generation), proxy_type: 'tcp', remote_port: assignment.forwardPort,
      ...extra, metas: { axbridge_bridge_id: id, axbridge_connector_id: assignment.connectorId, axbridge_generation: String(assignment.generation), axbridge_revision: String(assignment.bridgeRevision), ...(extra.metas as Record<string, string> | undefined) },
    });
  };
  return { hook, policy, post, login, proxy, credentials, registrations, reservations, a, b, revoked, reservationRevoked,
    set verifier(value: ((input: PresentedCredential) => Promise<CredentialLease | null>) | undefined) { verifier = value; } };
}

test('verified connector and host reservation allow only its assigned TCP bridge', async () => {
  const f = await fixture(), user = await f.login();
  expect((await f.proxy(user)).reject).toBe(false);
  expect((await f.post('NewUserConn', { user, proxy_name: frpProxyName('alpha', 1), proxy_type: 'tcp' })).reject).toBe(false);
  expect((await f.proxy(user, 'beta')).reject).toBe(true);
});

test('credential pinning prevents same-owner credentials from claiming a different connector', async () => {
  const f = await fixture();
  f.registrations.set('beta', { ...f.registrations.get('beta')!, ownerId: 'owner-a' });
  f.credentials.set('a', { ...f.a, bridgeIds: ['alpha', 'beta'] });
  const user = await f.login();
  expect((await f.proxy(user, 'beta')).reject).toBe(true);
});

test('wrong ports, proxy names/types, shared groups and forged assignment versions are denied', async () => {
  const f = await fixture(), user = await f.login();
  const overrides = [
    { remote_port: 41002 }, { proxy_type: 'udp' }, { proxy_name: 'victim-proxy' }, { group: 'shared', group_key: 'key' },
    { metas: { axbridge_bridge_id: 'alpha', axbridge_generation: '2', axbridge_revision: '1' } },
    { metas: { axbridge_bridge_id: 'alpha', axbridge_generation: '1', axbridge_revision: '2' } },
    { metas: { axbridge_bridge_id: 'alpha', axbridge_generation: '1.0', axbridge_revision: '1' } },
  ];
  for (const extra of overrides) expect((await f.proxy(user, 'alpha', extra)).reject).toBe(true);
});

test('unknown, expired, revoked and wrong-use credentials cannot create a session', async () => {
  const f = await fixture();
  for (const [token, lease] of [
    ['expired', { ...f.a, expiresAt: 1 }],
    ['revoked', { ...f.a, revoked: AbortSignal.abort() }],
    ['agent', { ...f.a, use: 'agent' as const }],
    ['scope', { ...f.a, capabilities: [] }],
  ] as const) f.credentials.set(token, lease);
  for (const token of ['unknown', 'expired', 'revoked', 'agent', 'scope']) expect((await f.post('Login', { privilege_key: token })).reject).toBe(true);
});

test('client-selected identity and another credential run ID cannot replace a live session', async () => {
  const f = await fixture(), owner = await f.login();
  expect(owner.user).not.toBe('untrusted-user');
  expect((await f.post('Login', { privilege_key: 'b', run_id: owner.run_id, user: owner.user })).reject).toBe(true);
  expect((await f.proxy({ ...owner, user: 'victim-user' })).reject).toBe(true);
  expect((await f.proxy(owner)).reject).toBe(false);
});

test('Ping and work connections must use the credential bound to that session', async () => {
  const f = await fixture(), user = await f.login();
  await f.login('b');
  for (const op of ['Ping', 'NewWorkConn']) {
    const content = { user, privilege_key: 'b', ...(op === 'NewWorkConn' ? { run_id: user.run_id } : {}) };
    expect((await f.post(op, content)).reject).toBe(true);
    expect((await f.post(op, { ...content, privilege_key: 'a' })).reject).toBe(false);
  }
});

test('reconnect epochs prevent delayed old callbacks from changing the replacement session', async () => {
  const f = await fixture(), first = await f.login();
  expect((await f.proxy(first)).reject).toBe(false);
  const second = await f.login('a', first.run_id);
  expect(second.run_id).toBe(first.run_id);
  expect((await f.proxy(second)).reject).toBe(false);
  expect((await f.post('CloseProxy', { user: first, proxy_name: frpProxyName('alpha', 1) })).reject).toBe(true);
  expect((await f.post('NewUserConn', { user: second, proxy_name: frpProxyName('alpha', 1), proxy_type: 'tcp' })).reject).toBe(false);
});

test('reservation replacement and unpublished policy stop new data connections', async () => {
  const f = await fixture(), user = await f.login();
  await f.proxy(user);
  const old = f.reservations.get('alpha')!;
  f.reservations.set('alpha', { ...old, assignment: { ...old.assignment, generation: 2 } });
  expect((await f.post('NewUserConn', { user, proxy_name: frpProxyName('alpha', 1), proxy_type: 'tcp' })).reject).toBe(true);
  f.reservations.set('alpha', old);
  f.registrations.set('alpha', { ...f.registrations.get('alpha')!, desiredState: 'unpublished' });
  expect((await f.proxy(user)).reject).toBe(true);
});

test('revocation and reservation invalidation do not leave cached data admission usable', async () => {
  const f = await fixture(), user = await f.login();
  await f.proxy(user);
  f.reservationRevoked.abort();
  expect((await f.post('NewUserConn', { user, proxy_name: frpProxyName('alpha', 1), proxy_type: 'tcp' })).reject).toBe(true);
  f.revoked.abort();
  expect((await f.post('Ping', { user, privilege_key: 'a' })).reject).toBe(true);
});

test('session capacity is bounded without preventing authenticated same-credential replacement', async () => {
  const f = await fixture(1), user = await f.login();
  expect((await f.post('Login', { privilege_key: 'b' })).reject).toBe(true);
  const replacement = await f.login('a', user.run_id);
  expect((await f.proxy(replacement)).reject).toBe(false);
});

test('a timed-out verifier cannot later consume session capacity', async () => {
  // Real callback deadline on a loopback HTTP server, not a wall-clock sleep guess.
  const f = await fixture(1, 100), verified = Promise.withResolvers<CredentialLease>();
  f.verifier = async input => input.use === 'connector' && input.token === 'slow' ? verified.promise : f.b;
  expect((await f.post('Login', { privilege_key: 'slow' })).reject).toBe(true);
  verified.resolve(f.a);
  expect((await f.post('Login', { privilege_key: 'b' })).reject).toBe(false);
});

test('provider failure is denied without echoing the supplied token', async () => {
  const f = await fixture();
  f.verifier = async () => { throw new Error('private provider details'); };
  const reply = await f.post('Login', { privilege_key: 'secret-do-not-echo' });
  expect(reply.reject).toBe(true);
  expect(JSON.stringify(reply)).not.toContain('secret-do-not-echo');
  expect(JSON.stringify(reply)).not.toContain('private provider details');
});

test('browser calls and mismatched callback versions/operations cannot authorize proxies', async () => {
  const f = await fixture();
  const request = { version: '0.1.0', op: 'Login', content: { privilege_key: 'a' } };
  const browser = await fetch(f.hook.url + '?version=0.1.0&op=Login', { method: 'POST', headers: { 'content-type': 'application/json', origin: 'https://evil.invalid' }, body: JSON.stringify(request) });
  expect(browser.status).toBe(403);
  const wrong = await fetch(f.hook.url + '?version=0.1.0&op=NewProxy', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(request) });
  expect((await wrong.json() as HookReply).reject).toBe(true);
});

test('a retiring proxy may heart-beat with its enrollment successor credential but not with another principal or an unrelated credential', async () => {
  const f = await fixture();
  const user = await f.login(); expect((await f.proxy(user)).reject).toBe(false);
  const successor: CredentialLease = { ...f.a, credentialId: 'credential-a2', revoked: new AbortController().signal };
  const unrelated: CredentialLease = { ...f.a, credentialId: 'credential-x', revoked: new AbortController().signal };
  f.credentials.set('a2', successor); f.credentials.set('x', unrelated);
  const ping = (token: string) => f.post('Ping', { user, run_id: user.run_id, privilege_key: token });
  expect((await ping('a')).reject).toBe(false);
  // Not yet announced as successor: denied, and the session survives the refused rotation.
  expect((await ping('a2')).reject).toBe(true); expect((await ping('a')).reject).toBe(false);
  f.reservations.set('alpha', { ...f.reservations.get('alpha')!, successorCredentialIds: ['credential-a2'] });
  expect((await ping('a2')).reject).toBe(false);
  expect((await ping('x')).reject).toBe(true);
  expect((await ping('b')).reject).toBe(true);
  // Predecessor credential expired during drain: its own heartbeat is refused, the successor's keeps the proxy alive, revocation still ends it.
  (f.a as { expiresAt: number }).expiresAt = Date.now() - 1;
  expect((await ping('a')).reject).toBe(true);
  expect((await ping('a2')).reject).toBe(false);
  f.reservationRevoked.abort();
  expect((await ping('a2')).reject).toBe(true);
});

test('a renewed credential (new id, same principal) may resume its own run ID; another principal still cannot', async () => {
  const f = await fixture(), first = await f.login();
  // Renewal: the connector presents a successor credential of the same principal while frpc reconnects with the run ID it already holds.
  f.credentials.set('a2', { ...f.a, credentialId: 'credential-a2', revoked: new AbortController().signal });
  const resumed = await f.post('Login', { privilege_key: 'a2', run_id: first.run_id, user: 'untrusted-user' });
  expect(resumed.reject).toBe(false); expect(resumed.content!.run_id).toBe(first.run_id);
  const stolen = await f.post('Login', { privilege_key: 'b', run_id: first.run_id, user: 'untrusted-user' });
  expect(stolen.reject).toBe(true);
});

test('logins of renewed credentials do not accumulate: sessions whose credential has long expired free their slot', async () => {
  // Every renewal logs in with a new credential; a live frpc keeps its own session fresh through Ping rotation.
  // Observed live: after ~10 h of 10-minute renewals the host refused every login (too_many_sessions) and frpc exited.
  const f = await fixture(2);
  const mint = (id: string, expiresAt: number): CredentialLease => ({ ...f.a, credentialId: id, expiresAt, revoked: new AbortController().signal });
  f.credentials.set('old-1', mint('old-1', Date.now() + 60_000)); f.credentials.set('old-2', mint('old-2', Date.now() + 60_000));
  await f.login('old-1'); await f.login('old-2');
  // Both credentials expired long ago (no rotation: those frpc processes are gone).
  for (const id of ['old-1', 'old-2']) (f.credentials.get(id) as { expiresAt: number }).expiresAt = Date.now() - 120_000;
  f.credentials.set('fresh', mint('fresh', Date.now() + 60_000));
  await f.login('fresh');
  // A session whose credential expired only moments ago (a heartbeat may still rotate it) keeps its slot.
  f.credentials.set('recent', mint('recent', Date.now() + 60_000)); await f.login('recent');
  (f.credentials.get('recent') as { expiresAt: number }).expiresAt = Date.now() - 1_000;
  f.credentials.set('third', mint('third', Date.now() + 60_000));
  expect((await f.post('Login', { privilege_key: 'third', run_id: '', user: 'untrusted-user' })).reject).toBe(true);
});
