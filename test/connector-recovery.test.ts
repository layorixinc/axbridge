import { expect, test } from 'bun:test';
import type { ConnectorSession } from '../src/app/connector';
import { ConnectorFailure, connectorFailure } from '../src/connector/failure';
import { renewConnector } from '../src/connector/client';
import { runConnectorRecovery } from '../src/connector/recovery';

function fixture() {
  const controller = new AbortController(), events: Array<{ event: string; fields: Record<string, string | number> }> = [];
  const active = new Set<number>(); let maximumActive = 0;
  function session(generation: number) {
    active.add(generation); maximumActive = Math.max(maximumActive, active.size);
    const closed = Promise.withResolvers<ConnectorFailure>();
    const result: ConnectorSession = {
      assignment: { bridgeId: 'alpha', connectorId: 'connector', generation, bridgeRevision: 1, forwardPort: 12345 },
      ready: Promise.resolve(), closed: closed.promise, expiresAtMonotonicMs: performance.now() + 60_000,
      async stop() { active.delete(generation); closed.resolve(new ConnectorFailure('stopped', 'shutdown')); },
      async adoptSuccessorToken() {},
    };
    return { result, lose(reason: ConnectorFailure) { active.delete(generation); closed.resolve(reason); } };
  }
  return { controller, active, events, session, maximumActive: () => maximumActive,
    report(event: string, fields: Record<string, string | number>) { events.push({ event, fields }); } };
}

test('one transient status loss reconnects a new generation after old access closes', async () => {
  const f = fixture(); let generation = 0;
  const first = f.session(1); let firstReason: ConnectorFailure | undefined;
  void first.result.closed.then(reason => { firstReason = reason; });
  await runConnectorRecovery({ signal: f.controller.signal, renewalLeadMs: 1000, renew: async () => {},
    connect: async () => ++generation === 1 ? first.result : f.session(generation).result,
    report(event, fields) {
      f.report(event, fields);
      if (event === 'ready' && fields.generation === 1) first.lose(new ConnectorFailure('control_unavailable', 'status', 503));
      if (event === 'ready' && fields.generation === 2) f.controller.abort();
    } });
  expect(f.events.filter(e => e.event === 'ready').map(e => e.fields.generation)).toEqual([1, 2]);
  expect(firstReason?.code).toBe('control_unavailable');
  expect(f.events.find(e => e.event === 'disconnected')?.fields).toMatchObject({ code: 'control_unavailable', phase: 'status', httpStatus: 503 });
  expect(f.maximumActive()).toBe(1); expect(f.active.size).toBe(0);
}, 10_000);

for (const [code, phase, httpStatus] of [
  ['authorization_denied', 'status', 403], ['credential_expired', 'credential', undefined], ['cleanup_failed', 'shutdown', undefined],
] as const) test(`${code} remains terminal instead of minting a replacement connection`, async () => {
  const f = fixture(); let connections = 0;
  const first = f.session(1);
  await expect(runConnectorRecovery({ signal: f.controller.signal, renewalLeadMs: 1000, renew: async () => {},
    connect: async () => { connections++; return first.result; },
    report(event, fields) { f.report(event, fields); if (event === 'ready') first.lose(new ConnectorFailure(code, phase, httpStatus)); },
  })).rejects.toMatchObject({ code });
  expect(connections).toBe(1); expect(f.events.some(e => e.event === 'reconnecting')).toBe(false); expect(f.active.size).toBe(0);
});

test('cancellation during recovery backoff prevents new enrollment or native startup', async () => {
  const f = fixture(); let connections = 0;
  await runConnectorRecovery({ signal: f.controller.signal, renewalLeadMs: 1000, renew: async () => {},
    connect: async () => { connections++; throw new ConnectorFailure('control_unavailable', 'reserve', 503); },
    report(event, fields) { f.report(event, fields); if (event === 'reconnecting') f.controller.abort(); } });
  expect(connections).toBe(1); expect(f.events.some(e => e.event === 'ready')).toBe(false);
});

test('unknown credential failures cannot leak secrets through structured diagnostics', async () => {
  const f = fixture(), secret = 'synthetic-bearer-' + crypto.randomUUID();
  await expect(runConnectorRecovery({ signal: f.controller.signal, renewalLeadMs: 1000,
    renew: async () => { throw new Error(secret); }, connect: async () => f.session(1).result, report: f.report,
  })).rejects.toMatchObject({ code: 'operation_failed', phase: 'renew' });
  expect(JSON.stringify(f.events)).not.toContain(secret); expect(f.active.size).toBe(0);
});

test('persistent transport outage exhausts five attempts without opening access', async () => {
  const f = fixture(); let attempts = 0;
  await expect(runConnectorRecovery({ signal: f.controller.signal, renewalLeadMs: 1000, renew: async () => {},
    connect: async () => { attempts++; throw new ConnectorFailure('control_unavailable', 'reserve', 503); }, report: f.report,
  })).rejects.toMatchObject({ code: 'control_unavailable' });
  expect(attempts).toBe(5); expect(f.events.filter(e => e.event === 'reconnecting').map(e => e.fields.delayMs)).toEqual([2000, 4000, 8000, 16000]);
  expect(f.active.size).toBe(0);
}, 40_000);

test('an SDK-wrapped transport failure remains recoverable without exposing its outer message', async () => {
  const f = fixture(); let renewals = 0;
  await runConnectorRecovery({ signal: f.controller.signal, renewalLeadMs: 1000,
    renew: async () => { if (++renewals === 1) throw new Error('synthetic-private-response', { cause: new ConnectorFailure('control_unavailable', 'renew', 503) }); },
    connect: async () => f.session(1).result,
    report(event, fields) { f.report(event, fields); if (event === 'ready') f.controller.abort(); },
  });
  expect(f.events.filter(e => e.event === 'ready').map(e => e.fields.generation)).toEqual([1]);
  expect(f.events.find(e => e.event === 'connection_failed')?.fields).toMatchObject({ code: 'control_unavailable', phase: 'renew', httpStatus: 503 });
  expect(JSON.stringify(f.events)).not.toContain('synthetic-private-response');
});

test('unconfirmed local cleanup stops recovery and retains its safe failure reason', async () => {
  const f = fixture(), first = f.session(1); let connections = 0;
  first.result.stop = async () => { throw new Error('synthetic-private-native-error'); };
  await expect(runConnectorRecovery({ signal: f.controller.signal, renewalLeadMs: 1000, renew: async () => {},
    connect: async () => { connections++; return first.result; },
    report(event, fields) { f.report(event, fields); if (event === 'ready') first.lose(new ConnectorFailure('control_unavailable', 'status', 503)); },
  })).rejects.toMatchObject({ code: 'cleanup_failed' });
  expect(connections).toBe(1);
  expect(f.events.find(e => e.event === 'connection_failed')?.fields).toMatchObject({ code: 'cleanup_failed', phase: 'shutdown' });
  expect(JSON.stringify(f.events)).not.toContain('synthetic-private-native-error');
});

test('cancellation aborts an in-flight issuer request before its normal timeout', async () => {
  const controller = new AbortController(), requested = Promise.withResolvers<void>(), release = Promise.withResolvers<Response>();
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch() { requested.resolve(); return release.promise; } });
  const issuer = server.url.origin; let persisted = false;
  const credential = { version: 1 as const, credentialId: 'fixture', accessToken: 'synthetic', expiresAt: Date.now() + 60_000,
    issuer, clientId: 'fixture-client', clientSecret: 'synthetic-secret', resource: 'https://connector.invalid' };
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const pending = renewConnector({ signal: controller.signal, allowLoopbackHttp: true, store: {
      credentialRef: 'fixture',
      async read() { return { role: 'connector', hostOrigin: issuer, bridgeId: 'alpha', connectorId: 'fixture', localEndpoint: 'http://127.0.0.1:5555/mcp', credentialRef: 'fixture' }; },
      async readCredential() { return credential; }, async saveEnrollment() { throw new Error('Not an enrollment'); },
      async replaceCredential() { persisted = true; }, async close() {},
    } }).catch((error: unknown) => error);
    await requested.promise; controller.abort();
    const failure = await Promise.race([pending, new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('Cancellation did not reach the issuer')), 1000); })]);
    expect(connectorFailure(failure, 'renew').code).toBe('stopped'); expect(persisted).toBe(false);
  } finally { clearTimeout(timer); release.resolve(new Response(null, { status: 503 })); await server.stop(true); }
});

test('scheduled renewal connects the successor before stopping the predecessor and only falls back on failure', async () => {
  const f = fixture(); let generation = 0, failedOnce = false; const order: string[] = [];
  const make = () => { const s = f.session(++generation); return { ...s, result: { ...s.result, expiresAtMonotonicMs: performance.now() + 150 } }; };
  await runConnectorRecovery({ signal: f.controller.signal, renewalLeadMs: 50,
    renew: async () => { order.push('renew'); },
    connect: async () => { order.push('connect active=' + [...f.active].join(',')); if (generation === 2 && !failedOnce) { failedOnce = true; throw new ConnectorFailure('control_unavailable', 'reserve', 503); } return make().result; },
    report(event, fields) { f.report(event, fields); if (event === 'ready' && fields.generation === 3) f.controller.abort(); } });
  expect(f.maximumActive()).toBe(2);
  expect(order.slice(0, 6)).toEqual(['renew', 'connect active=', 'renew', 'connect active=1', 'renew', 'connect active=2']);
  expect(f.events.filter(e => e.event === 'ready').map(e => e.fields.generation)).toEqual([1, 2, 3]);
  expect(f.events.some(e => e.event === 'reconnecting')).toBe(true); expect(f.active.size).toBe(0);
}, 10_000);

test('after promotion the predecessor is asked to drain before stopping, and shutdown is not blocked by a long drain', async () => {
  const f = fixture(); let generation = 0; const stops: Array<{ generation: number; drainMs: number | undefined }> = [];
  const make = () => { const s = f.session(++generation), g = generation; const original = s.result.stop;
    return { ...s, result: { ...s.result, expiresAtMonotonicMs: performance.now() + 150, async stop(graceMs: number, drainMs?: number) { stops.push({ generation: g, drainMs }); if (drainMs) await new Promise<void>(r => { const t = setTimeout(r, 3000); f.controller.signal.addEventListener('abort', () => { clearTimeout(t); r(); }, { once: true }); }); await original.call(s.result, graceMs); } } }; };
  const run = runConnectorRecovery({ signal: f.controller.signal, renewalLeadMs: 50, renew: async () => {}, connect: async () => make().result,
    report(event, fields) { f.report(event, fields); if (event === 'ready' && fields.generation === 2) setTimeout(() => f.controller.abort(), 100); } });
  const settled = await Promise.race([run.then(() => 'returned'), new Promise(resolve => setTimeout(() => resolve('blocked'), 2000))]);
  expect(settled).toBe('returned');
  expect(stops[0]).toEqual({ generation: 1, drainMs: expect.any(Number) }); expect(stops[0]!.drainMs!).toBeGreaterThan(0);
  await run; expect(f.active.size).toBe(0);
}, 10_000);
