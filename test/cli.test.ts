import { expect, test } from 'bun:test';
import { parseCommandLine } from '../src/cli';
import { LaunchConfigSchema } from '../src/config/launch';
import { parseSecretPacket } from '../src/cli/input';
import { join, resolve } from 'node:path';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { stateDirectory, markInitialized } from '../src/app/launch-state';
import { writePrivate } from '../src/secrets/vault-files';
import { startHostListener } from '../src/app/listener';
import { freePort, portClosed } from '../src/tunnel/native-http';

const asset = { path: resolve('private/frpc.exe'), sha256: 'a'.repeat(64), noticesPath: resolve('private/NOTICE') };
const connector = { role: 'connector', stateDirectory: resolve('private/state'), asset, development: true,
  hostOrigin: 'http://127.0.0.1:18080', tunnelOrigin: 'http://127.0.0.1:17000', issuer: 'http://127.0.0.1:19000',
  localEndpoint: 'http://127.0.0.1:5555/mcp', renewalLeadMs: 3000 };

test('CLI rejects credential flags and unknown role arguments', () => {
  expect(parseCommandLine(['connector', '--config', 'local.json', '--init', '--secrets-stdin'])).toMatchObject({ role: 'connector', init: true, secretsStdin: true });
  for (const args of [['host', '--config', 'x', '--token', 'private'], ['host', 'connector', '--config', 'x'], ['host', '--config', 'x', '--upstream', 'http://private']]) expect(() => parseCommandLine(args)).toThrow();
});

test('launcher configuration cannot select arbitrary destinations, plaintext secrets or implicit HTTP trust', () => {
  expect(LaunchConfigSchema.safeParse(connector).success).toBe(true);
  expect(LaunchConfigSchema.safeParse({ ...connector, asset: undefined }).success).toBe(true); // engine comes from the consent-installed release
  for (const config of [
    { ...connector, development: false }, { ...connector, hostOrigin: 'http://remote.invalid' },
    { ...connector, localEndpoint: 'http://192.168.0.1:5555/mcp' }, { ...connector, passphrase: 'private' },
    { ...connector, asset: { ...asset, path: 'relative.exe' } }, { ...connector, stateDirectory: 'relative' },
  ]) expect(LaunchConfigSchema.safeParse(config).success).toBe(false);
});

test('host initialization uses embedded identity credentials, not external issuer grants', () => {
  const host = { role: 'host', stateDirectory: resolve('private/host'), asset, development: true, publicOrigin: 'http://127.0.0.1:18080',
    listenPort: 18080, controlPort: 17000, forwardPorts: [19001, 19002, 19003],
    limits: { maxConcurrent: 4, maxBodyBytes: 65536, maxDurationMs: 30000 },
    identity: { ownerEmail: 'owner@example.com', connectorTtlSeconds: 60 } };
  expect(LaunchConfigSchema.safeParse(host).success).toBe(true);
  expect(LaunchConfigSchema.safeParse({ ...host, forwardPorts: [19001] }).success).toBe(false); // three ports per bridge
  expect(LaunchConfigSchema.safeParse({ ...host, ownerBridgeIds: ['alpha'] }).success).toBe(true); // legacy seed remains accepted
  expect(LaunchConfigSchema.safeParse({ ...host, trust: [], connectorIssuer: {} }).success).toBe(false);
  const command = parseCommandLine(['host', '--config', 'x', '--init', '--secrets-stdin']);
  expect(parseSecretPacket(command, { passphrase: 'synthetic', confirmPassphrase: 'synthetic', ownerPassword: 'owner-password-12345' }).ownerPassword).toBe('owner-password-12345');
  expect(() => parseSecretPacket(command, { passphrase: 'synthetic', confirmPassphrase: 'synthetic', ownerToken: 'old', issuerRegistrationToken: 'old' })).toThrow();
});

test('initial connector packet requires matching passphrases and exact local approval without reflecting secrets', () => {
  const command = parseCommandLine(['connector', '--config', 'x', '--init', '--secrets-stdin']);
  const packet = { passphrase: 'synthetic', confirmPassphrase: 'synthetic', enrollmentToken: 'axenr1_' + 'A'.repeat(43), approvedEndpoint: connector.localEndpoint };
  expect(parseSecretPacket(command, packet, connector.localEndpoint).approvedEndpoint).toBe(connector.localEndpoint);
  const marker = 'PRIVATE-MARKER';
  for (const input of [{ ...packet, confirmPassphrase: marker }, { ...packet, approvedEndpoint: 'http://127.0.0.1:9999/mcp' }, { ...packet, extra: marker }]) {
    try { parseSecretPacket(command, input, connector.localEndpoint); throw new Error('accepted'); }
    catch (error) { expect(String(error)).not.toContain(marker); expect(String(error)).not.toContain('accepted'); }
  }
});

test('incomplete state and stale native artifacts block launch without resetting existing files', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-cli-state-'));
  try {
    const config = LaunchConfigSchema.parse({ ...connector, stateDirectory: join(root, 'state') });
    const state = await stateDirectory(config, true);
    const privateFile = join(state, 'private-record');
    await writePrivate(privateFile, new TextEncoder().encode('synthetic-existing-record'));
    await expect(stateDirectory(config, false)).rejects.toThrow('initialization');
    await markInitialized(state, 'connector');
    const artifact = join(state, 'native-owned', `frpc-${crypto.randomUUID()}.jwt`);
    await writePrivate(artifact, new TextEncoder().encode('synthetic-credential'));
    await expect(stateDirectory(config, false)).rejects.toThrow('cleanup pending');
    expect(await readFile(privateFile, 'utf8')).toBe('synthetic-existing-record');
    expect(await readFile(artifact, 'utf8')).toBe('synthetic-credential');
  } finally { await rm(root, { recursive: true, force: true }); }
}, 30_000);

test('host facade preserves public origin, confines private control Host and closes its real listener', async () => {
  const port = await freePort(), publicOrigin = `http://127.0.0.1:${port}`;
  let contacts = 0;
  const component = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch(request) {
    contacts++;
    return Response.json({ host: request.headers.get('host'), forwarded: request.headers.get('x-forwarded-host'), path: new URL(request.url).pathname });
  } });
  const target = `http://127.0.0.1:${component.port}`;
  const listener = await startHostListener({ publicOrigin, port, identity: target });
  try {
    const discovery = await fetch(publicOrigin + '/auth/.well-known/openid-configuration');
    expect(discovery.ok).toBe(true); await discovery.body?.cancel();
    const unavailable = await fetch(publicOrigin + '/b/alpha/mcp');
    expect(unavailable.status).toBe(503); await unavailable.body?.cancel();
    expect(contacts).toBe(1);
    listener.activate({ gateway: target, management: target, enrollment: target, bindings: target });
    const publicRequest = await fetch(publicOrigin + '/b/alpha/mcp', { headers: { 'x-forwarded-host': 'attacker.invalid' } });
    expect(await publicRequest.json()).toEqual({ host: new URL(publicOrigin).host, forwarded: null, path: '/b/alpha/mcp' });
    const privateRequest = await fetch(publicOrigin + '/bindings/status', { method: 'POST', body: '{}' });
    expect(await privateRequest.json()).toMatchObject({ host: new URL(target).host, path: '/bindings/status' });
    const denied = await fetch(publicOrigin + '/handler'); expect(denied.status).toBe(404); await denied.body?.cancel();
    expect(contacts).toBe(3);
    await Promise.all([listener.close(), listener.close()]);
    expect(await portClosed(port)).toBe(true);
  } finally { await listener.close(); await component.stop(true); }
});

test('a requested stop exits cleanly while other launch failures stay failures', async () => {
  const { launchOutcome } = await import('../src/app/launch-state');
  const requested = new AbortController(); requested.abort();
  expect(launchOutcome(new DOMException('The operation was aborted.', 'AbortError'), requested.signal)).toEqual({ code: 0 });
  expect(launchOutcome(new Error('stopped'), requested.signal)).toEqual({ code: 0 });
  expect(launchOutcome(new DOMException('The operation was aborted.', 'AbortError'), new AbortController().signal)).toMatchObject({ code: 1, reason: 'The operation was aborted.' });
  expect(launchOutcome(new Error('Invalid launcher configuration'), requested.signal)).toMatchObject({ code: 1, reason: 'Invalid launcher configuration' });
});
