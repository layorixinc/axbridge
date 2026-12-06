import { expect, test } from 'bun:test';
import { startSetupServer } from '../src/setup/server';
import { SetupError, type SetupBackend } from '../src/setup/contracts';

async function fixture() {
  let calls = 0;
  const backend: SetupBackend = {
    async list() { calls++; return []; },
    async discover() { calls++; throw new SetupError(400, 'test_discovery_rejected'); },
    async manifest() { calls++; throw new SetupError(400, 'manifest_unavailable'); },
    async create() { calls++; throw new SetupError(400, 'test_creation_rejected'); },
    async unlock() { calls++; throw new SetupError(403, 'unlock_failed'); },
    async update() { calls++; throw new SetupError(409, 'revision_conflict'); },
    async start() { calls++; throw new SetupError(400, 'profile_unavailable'); },
    async stop() { calls++; throw new SetupError(400, 'profile_unavailable'); },
    async lock() { calls++; throw new SetupError(400, 'profile_unavailable'); },
    async remove() { calls++; throw new SetupError(400, 'profile_unavailable'); },
    async test() { calls++; throw new Error('private-upstream-credential-must-not-escape'); },
  };
  const controller = new AbortController(), server = await startSetupServer({ backend, signal: controller.signal });
  async function bootstrap() {
    const response = await fetch(server.origin + '/bootstrap', { method: 'POST', headers: { origin: 'null', 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ secret: server.bootstrapSecret }), redirect: 'manual' });
    expect(response.status).toBe(200);
    const html = await response.text();
    const capability = /name="setup-capability" content="([A-Za-z0-9_-]+)"/.exec(html)?.[1];
    expect(capability).toBeDefined();
    return capability!;
  }
  return { ...server, bootstrap, calls: () => calls, controller };
}

test('private setup bootstrap is one-use and profile APIs reject anonymous/cross-origin access before backend work', async () => {
  const f = await fixture();
  try {
    expect((await fetch(f.origin + '/api/profiles')).status).toBe(401); expect(f.calls()).toBe(0);
    const capability = await f.bootstrap();
    const replay = await fetch(f.origin + '/bootstrap', { method: 'POST', headers: { origin: 'null', 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ secret: f.bootstrapSecret }) });
    expect(replay.status).toBe(409);
    const denied = await fetch(f.origin + '/api/profiles', { headers: { authorization: 'Bearer ' + capability, origin: 'https://attacker.invalid' } });
    expect(denied.status).toBe(403); expect(f.calls()).toBe(0);
    const allowed = await fetch(f.origin + '/api/profiles', { headers: { authorization: 'Bearer ' + capability } });
    expect(allowed.status).toBe(200); expect(await allowed.json()).toEqual({ profiles: [] }); expect(f.calls()).toBe(1);
    const page = await fetch(f.origin + '/'); expect(page.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    const text = await page.text(); expect(text).not.toContain(capability); expect(text).not.toContain(f.bootstrapSecret);
  } finally { await f.close(); }
});

test('setup mutations require same-origin JSON, bounded bodies and secret-free error responses', async () => {
  const f = await fixture();
  try {
    const capability = await f.bootstrap(), authorization = 'Bearer ' + capability;
    const badOrigin = await fetch(f.origin + '/api/discover', { method: 'POST', headers: { authorization, 'content-type': 'application/json' }, body: '{}' });
    expect(badOrigin.status).toBe(403); expect(f.calls()).toBe(0);
    const huge = await fetch(f.origin + '/api/discover', { method: 'POST', headers: { authorization, origin: f.origin, 'content-type': 'application/json' }, body: 'x'.repeat(70000) });
    expect(huge.status).toBe(413); expect(f.calls()).toBe(0);
    const rejected = await fetch(f.origin + '/api/discover', { method: 'POST', headers: { authorization, origin: f.origin, 'content-type': 'application/json' },
      body: JSON.stringify({ endpoint: 'http://127.0.0.1:5555/mcp', consent: true }) });
    expect(rejected.status).toBe(400); expect(await rejected.json()).toEqual({ code: 'test_discovery_rejected' });
    const invalid = await fetch(f.origin + '/api/profiles/unlock', { method: 'POST', headers: { authorization, origin: f.origin, 'content-type': 'application/json' },
      body: JSON.stringify({ id: '../outside', passphrase: 'private-upstream-credential-must-not-escape' }) });
    expect(invalid.status).toBe(400); expect(await invalid.text()).not.toContain('private-upstream-credential'); expect(f.calls()).toBe(1);
  } finally { await f.close(); }
});

test('manifest route requires the local capability, refuses non-loopback or decorated URLs before the backend, and relays backend codes', async () => {
  const f = await fixture();
  try {
    const capability = await f.bootstrap(), headers = { origin: f.origin, authorization: 'Bearer ' + capability, 'content-type': 'application/json' };
    const body = (url: string, extra: Record<string, unknown> = {}) => JSON.stringify({ url, consent: true, ...extra });
    const anonymous = await fetch(f.origin + '/api/manifest', { method: 'POST', headers: { origin: f.origin, 'content-type': 'application/json' }, body: body('http://127.0.0.1:43821/m.json') });
    expect(anonymous.status).toBe(401); await anonymous.body?.cancel();
    for (const url of ['http://example.invalid/m.json', 'http://127.0.0.1:43821/m.json?x=1', 'not a url']) {
      const refused = await fetch(f.origin + '/api/manifest', { method: 'POST', headers, body: body(url) });
      expect(refused.status).toBe(400); await refused.body?.cancel();
    }
    const extra = await fetch(f.origin + '/api/manifest', { method: 'POST', headers, body: body('http://127.0.0.1:43821/m.json', { allowWrites: true }) });
    expect(extra.status).toBe(400); await extra.body?.cancel(); expect(f.calls()).toBe(0);
    const reached = await fetch(f.origin + '/api/manifest', { method: 'POST', headers, body: body('http://127.0.0.1:43821/m.json') });
    expect(reached.status).toBe(400); expect(await reached.json()).toEqual({ code: 'manifest_unavailable' }); expect(f.calls()).toBe(1);
  } finally { await f.close(); }
});

