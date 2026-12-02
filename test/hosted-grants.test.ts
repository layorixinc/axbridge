import { expect, test } from 'bun:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { openCredentialStore } from '../src/storage/credential-store';
import type { CredentialDefinition } from '../src/identity/records';

const definition = (tokenId = crypto.randomUUID()): CredentialDefinition => ({ credentialId: crypto.randomUUID(), issuer: 'https://issuer.example/auth',
  subject: 'verified-human-owner', tokenId, owner: { issuer: 'https://issuer.example/auth', subject: 'reviewed-platform-owner' },
  use: 'agent', audience: 'https://bridge.example/b/alpha/mcp', capabilities: ['bridge:access'], bridgeIds: ['alpha'], expiresAt: Date.now() + 60000 });

test('hosted client revocation survives reopen and blocks racing/new JWT registration without reviving older grants', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-hosted-grants-')), path = join(root, 'credentials.sqlite');
  let store = openCredentialStore(path);
  try {
    const first = definition(); store.hosted.register('reviewed-client-a', first);
    store.hosted.revoke('reviewed-client-a');
    expect(store.get(first.credentialId)?.revokedAt).not.toBeNull();
    const racing = definition(); expect(() => store.hosted.register('reviewed-client-a', racing)).toThrow();
    expect(store.get(racing.credentialId)).toBeNull();
    store.close(); store = openCredentialStore(path);
    expect(store.hosted.isRevoked('reviewed-client-a')).toBe(true);
    expect(() => store.hosted.register('reviewed-client-a', definition())).toThrow();
    const fresh = definition(); store.hosted.register('reviewed-client-b', fresh);
    expect(store.get(fresh.credentialId)?.revokedAt).toBeNull();
    expect(store.get(first.credentialId)?.revokedAt).not.toBeNull();
  } finally { store.close(); await rm(root, { recursive: true, force: true }); }
});

test('revocation before first issuance remains sticky; failed association does not leave an unrelated registration', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-hosted-atomic-')), store = openCredentialStore(join(root, 'credentials.sqlite'));
  try {
    store.hosted.revoke('pending-client');
    expect(() => store.hosted.register('pending-client', definition())).toThrow();
    const first = definition(); store.hosted.register('reviewed-client', first);
    expect(() => store.hosted.register('different-client', { ...definition(), tokenId: first.tokenId })).toThrow();
    store.hosted.revoke('different-client');
    expect(store.get(first.credentialId)?.revokedAt).toBeNull();
    expect(() => store.hosted.register('bad-purpose', { ...definition(), capabilities: ['bridge:manage'] })).toThrow();
  } finally { store.close(); await rm(root, { recursive: true, force: true }); }
});
