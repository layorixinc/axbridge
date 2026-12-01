import { afterEach, expect, test } from 'bun:test';
import { mkdtemp, readFile, writeFile, rm, mkdir, chmod, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createVault, openVault, type Vault } from '../src/secrets/vault';
import { Decrypter, Encrypter, identityToRecipient } from 'age-encryption';
import * as z from 'zod/v4';

const roots: string[] = [], opened: Vault[] = [];
const passphrase = ' synthetic vault passphrase 한글 123456 ';
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-vault-test-')); roots.push(root);
  return { root, directory: join(root, 'vault') };
}
async function create(directory: string) { const vault = await createVault({ directory, passphrase }); opened.push(vault); return vault; }
afterEach(async () => {
  for (const vault of opened.splice(0)) await vault.close();
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});

test('encrypted vault survives reopen, serializes concurrent changes and removes entries', async () => {
  const { directory } = await fixture(), vault = await create(directory);
  const marker = `private-marker-${crypto.randomUUID()}`;
  expect(await vault.get('missing')).toBeNull();
  await Promise.all([vault.set('__proto__', marker), vault.set('second', '한글-secret'), vault.set('third', 'value')]);
  expect(await vault.get('__proto__')).toBe(marker);
  await vault.delete('third'); await vault.delete('absent'); await vault.close();
  const ciphertext = await readFile(join(directory, 'secrets.age'));
  expect(ciphertext.includes(Buffer.from(marker))).toBe(false);
  const reopened = await openVault({ directory, passphrase }); opened.push(reopened);
  expect(await reopened.get('__proto__')).toBe(marker);
  expect(await reopened.get('second')).toBe('한글-secret');
  expect(await reopened.get('third')).toBeNull();
}, 30_000);

test('explicit create cannot overwrite a vault and a second owner cannot open it', async () => {
  const { directory } = await fixture(), vault = await create(directory);
  await vault.set('stable', 'original');
  await expect(createVault({ directory, passphrase })).rejects.toThrow();
  await expect(openVault({ directory, passphrase })).rejects.toThrow(/locked/i);
  expect(await vault.get('stable')).toBe('original');
}, 30_000);

test('wrong passphrase and damaged ciphertext fail without resetting data', async () => {
  const { directory } = await fixture(), vault = await create(directory);
  await vault.set('stable', 'original'); await vault.close();
  await expect(openVault({ directory, passphrase: 'incorrect passphrase' })).rejects.toThrow(/unlock/i);
  const path = join(directory, 'secrets.age'), original = await readFile(path);
  const corrupted = Buffer.from(original); corrupted[corrupted.length - 1] ^= 1;
  await writeFile(path, corrupted);
  await expect(openVault({ directory, passphrase })).rejects.toThrow();
  expect(await readFile(path)).toEqual(corrupted);
  await writeFile(path, original.subarray(0, 20));
  await expect(openVault({ directory, passphrase })).rejects.toThrow();
  await writeFile(path, original);
  const restored = await openVault({ directory, passphrase }); opened.push(restored);
  expect(await restored.get('stable')).toBe('original');
}, 30_000);

test('password change preserves data ciphertext and encrypted backup reopens independently', async () => {
  const { root, directory } = await fixture(), vault = await create(directory);
  await vault.set('stable', 'original');
  const originalData = await readFile(join(directory, 'secrets.age'));
  const backup = join(root, 'backup'); await vault.backup(backup);
  const next = 'next independently protected password'; await vault.changePassphrase(next); await vault.close();
  expect(await readFile(join(directory, 'secrets.age'))).toEqual(originalData);
  await expect(openVault({ directory, passphrase })).rejects.toThrow(/unlock/i);
  const changed = await openVault({ directory, passphrase: next }); opened.push(changed);
  const copied = await openVault({ directory: backup, passphrase }); opened.push(copied);
  expect(await changed.get('stable')).toBe('original');
  expect(await copied.get('stable')).toBe('original');
}, 30_000);

test('invalid inputs cannot modify existing data and close drains accepted work', async () => {
  const { directory } = await fixture(), vault = await create(directory);
  await vault.set('stable', 'original');
  for (const reference of ['', 'a\0b', 'x'.repeat(257)]) {
    await expect(vault.get(reference)).rejects.toBeInstanceOf(TypeError);
    await expect(vault.set(reference, 'value')).rejects.toBeInstanceOf(TypeError);
    await expect(vault.delete(reference)).rejects.toBeInstanceOf(TypeError);
  }
  for (const value of ['', 'a\0b', 'x'.repeat(65537), '密'.repeat(21846)]) await expect(vault.set('stable', value)).rejects.toBeInstanceOf(TypeError);
  expect(await vault.get('stable')).toBe('original');
  const pending = vault.set('accepted', 'persisted'); const closing = vault.close();
  await expect(vault.get('accepted')).rejects.toThrow(/closed/i);
  await pending; await closing; await vault.close();
  const reopened = await openVault({ directory, passphrase }); opened.push(reopened);
  expect(await reopened.get('accepted')).toBe('persisted');
}, 30_000);

test('missing or incomplete stores are not silently initialized', async () => {
  const { root, directory } = await fixture();
  await expect(openVault({ directory, passphrase })).rejects.toThrow();
  await expect(readFile(join(directory, 'key.age'))).rejects.toThrow();
  await mkdir(directory, { mode: 0o700 }); await writeFile(join(directory, 'key.age'), 'incomplete', { mode: 0o600 });
  await expect(openVault({ directory, passphrase })).rejects.toThrow();
  expect(await readFile(join(directory, 'key.age'), 'utf8')).toBe('incomplete');
  await expect(createVault({ directory: root, passphrase })).rejects.toThrow();
});

test('vault directory links are rejected', async () => {
  const { root, directory } = await fixture(); await create(directory);
  const linked = join(root, 'redirected'); await symlink(directory, linked, process.platform === 'win32' ? 'junction' : 'dir');
  await expect(openVault({ directory: linked, passphrase })).rejects.toThrow(/link/i);
}, 30_000);

test.skipIf(process.platform === 'win32')('POSIX stores with broad file permissions are rejected', async () => {
  const { directory } = await fixture(), vault = await create(directory); await vault.close();
  await chmod(join(directory, 'secrets.age'), 0o644);
  await expect(openVault({ directory, passphrase })).rejects.toThrow(/permission/i);
}, 30_000);

test('authenticated but unsupported, mixed or duplicate payloads fail closed', async () => {
  const { directory } = await fixture(), vault = await create(directory); await vault.close();
  const decrypt = new Decrypter(); decrypt.addPassphrase(passphrase);
  const key = z.object({ identity: z.string(), vaultId: z.string() }).parse(JSON.parse(await decrypt.decrypt(await readFile(join(directory, 'key.age')), 'text')));
  const valid = { version: 1, vaultId: key.vaultId, revision: 1, entries: [['stable', 'original']] };
  const payloads = [
    { ...valid, version: 2 }, { ...valid, vaultId: crypto.randomUUID() }, { ...valid, revision: 0 },
    { ...valid, entries: [['same', 'first'], ['same', 'second']] },
    { ...valid, entries: Array.from({ length: 1025 }, (_, index) => [`k${index}`, 'value']) },
  ];
  for (const payload of payloads) {
    const encrypt = new Encrypter(); encrypt.addRecipient(await identityToRecipient(key.identity));
    const ciphertext = await encrypt.encrypt(JSON.stringify(payload)); await writeFile(join(directory, 'secrets.age'), ciphertext);
    await expect(openVault({ directory, passphrase })).rejects.toThrow();
    expect(await readFile(join(directory, 'secrets.age'))).toEqual(Buffer.from(ciphertext));
  }
}, 40_000);

test('aggregate capacity failure preserves the prior encrypted snapshot', async () => {
  const { directory } = await fixture(), vault = await create(directory); await vault.close();
  const decrypt = new Decrypter(); decrypt.addPassphrase(passphrase);
  const key = z.object({ identity: z.string(), vaultId: z.string() }).parse(JSON.parse(await decrypt.decrypt(await readFile(join(directory, 'key.age')), 'text')));
  const payload = { version: 1, vaultId: key.vaultId, revision: 1,
    entries: Array.from({ length: 1023 }, (_, index) => [`k${index}`, 'x'.repeat(1011)]) };
  const encrypt = new Encrypter(); encrypt.addRecipient(await identityToRecipient(key.identity));
  const ciphertext = await encrypt.encrypt(JSON.stringify(payload)); await writeFile(join(directory, 'secrets.age'), ciphertext);
  const openedVault = await openVault({ directory, passphrase }); opened.push(openedVault);
  await expect(openedVault.set('overflow', 'x'.repeat(2560))).rejects.toBeInstanceOf(RangeError);
  expect(await openedVault.get('overflow')).toBeNull();
  expect(await openedVault.get('k0')).toBe('x'.repeat(1011));
  expect(await readFile(join(directory, 'secrets.age'))).toEqual(Buffer.from(ciphertext));
}, 30_000);

test('compare-and-set has one local registration winner and never overwrites a stale snapshot', async () => {
  const { directory } = await fixture(), vault = await create(directory);
  const results = await Promise.all([vault.compareAndSet('registration', null, 'first'), vault.compareAndSet('registration', null, 'second')]);
  expect(results.filter(Boolean)).toHaveLength(1);
  const current = await vault.get('registration'); expect(current).not.toBeNull();
  expect(await vault.compareAndSet('registration', 'stale', 'overwrite')).toBe(false);
  expect(await vault.get('registration')).toBe(current);
  expect(await vault.compareAndSet('registration', current, 'replacement')).toBe(true);
  await vault.close();
  const reopened = await openVault({ directory, passphrase }); opened.push(reopened);
  expect(await reopened.get('registration')).toBe('replacement');
}, 30_000);
