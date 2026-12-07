import { expect, test } from 'bun:test';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { buildHostConfig, ensureHostConfig } from '../src/config/host-init';
import { privateDirectory } from '../src/secrets/vault-files';
import { HostLaunchConfigSchema } from '../src/config/launch';
const syntheticHome = process.platform === 'win32' ? 'D:\\Users\\x\\.axbridge' : '/home/x/.axbridge';

test('answers become a validated host configuration with conservative defaults', () => {
  const config = buildHostConfig({ publicOrigin: 'https://axbridge.axsdk.ai', bridgeIds: 'canvas, notes', ownerEmail: 'Owner@Example.com' }, syntheticHome);
  expect(HostLaunchConfigSchema.safeParse(config).success).toBe(true);
  expect(config).toMatchObject({ role: 'host', publicOrigin: 'https://axbridge.axsdk.ai', listenPort: 18080, controlPort: 17000, forwardPorts: Array.from({ length: 30 }, (_, i) => 17001 + i),
    ownerBridgeIds: ['canvas', 'notes'], identity: { ownerEmail: 'owner@example.com', connectorTtlSeconds: 600, agentTtlSeconds: 600 }, stateDirectory: join(syntheticHome, 'host-state'), development: false });
  for (const bad of [{ publicOrigin: 'http://axbridge.axsdk.ai', bridgeIds: 'a', ownerEmail: 'a@b.c' }, { publicOrigin: 'https://x/path', bridgeIds: 'a', ownerEmail: 'a@b.c' },
    { publicOrigin: 'https://x', bridgeIds: '', ownerEmail: 'a@b.c' }, { publicOrigin: 'https://x', bridgeIds: 'Bad Name', ownerEmail: 'a@b.c' }, { publicOrigin: 'https://x', bridgeIds: 'a', ownerEmail: 'nope' }])
    expect(() => buildHostConfig(bad, syntheticHome)).toThrow();
});

test('the default host.json is written only when absent, only for the default path, and never over an existing file', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-host-init-'));
  try {
    const home = await privateDirectory(join(root, '.axbridge'), true), path = join(home, 'host.json');
    let prompts = 0;
    const ask = async (label: string) => { prompts++; return label.startsWith('Public') ? 'https://axbridge.axsdk.ai' : label.startsWith('Bridge') ? 'canvas' : label.startsWith('App UI zone') ? 'agxbridge.ai' : 'owner@axbridge.invalid'; };
    expect(await ensureHostConfig({ path, isDefault: true, interactive: true, ask })).toBe('created');
    expect(prompts).toBe(4);
    const written = JSON.parse(await readFile(path, 'utf8')); expect(written.ownerBridgeIds).toEqual(['canvas']);
    expect((await stat(path)).size).toBeGreaterThan(0);
    expect(await ensureHostConfig({ path, isDefault: true, interactive: true, ask })).toBe('existing'); expect(prompts).toBe(4);
    const explicit = join(home, 'other.json');
    expect(await ensureHostConfig({ path: explicit, isDefault: false, interactive: true, ask })).toBe('missing'); expect(prompts).toBe(4);
    await rm(path);
    expect(await ensureHostConfig({ path, isDefault: true, interactive: false, ask })).toBe('missing'); expect(prompts).toBe(4);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('each answer is validated in place and re-asked with a reason instead of failing after all three', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-host-reask-'));
  try {
    const home = await privateDirectory(join(root, '.axbridge'), true), path = join(home, 'host.json');
    const script = ['', 'http://axbridge.axsdk.ai', 'https://axbridge.axsdk.ai/', 'Bad Name', 'axcanvas', 'nope', 'owner@axbridge.invalid', 'https://agxbridge.ai', ''];
    const asked: string[] = [];
    const ask = async (label: string) => { asked.push(label); return script.shift()!; };
    expect(await ensureHostConfig({ path, isDefault: true, interactive: true, ask })).toBe('created');
    expect(asked.filter(l => l.includes('Public HTTPS origin')).length).toBe(3);
    expect(asked.filter(l => l.includes('Bridge names')).length).toBe(2);
    expect(asked.filter(l => l.includes('Owner sign-in email')).length).toBe(2);
    expect(asked.filter(l => l.includes('App UI zone')).length).toBe(2);
    expect(asked.some(l => /HTTPS/.test(l) && /again|invalid/i.test(l))).toBe(true);
    const written = JSON.parse(await readFile(path, 'utf8'));
    expect(written.publicOrigin).toBe('https://axbridge.axsdk.ai'); expect(written.ownerBridgeIds).toEqual(['axcanvas']);
  } finally { await rm(root, { recursive: true, force: true }); }
});
