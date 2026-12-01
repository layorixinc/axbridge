import { Database } from 'bun:sqlite';
import { join } from 'node:path';
import * as z from 'zod/v4';
import { Decrypter, Encrypter, generateX25519Identity, identityToRecipient } from 'age-encryption';
import type { SecretStore } from './store';
import { atomicReplace, privateDirectory, privatePaths, readPrivate, syncDirectory, writePrivate, VaultCommitIndeterminateError } from './vault-files';
import { keyOperation } from './vault-key';

export { VaultCommitIndeterminateError } from './vault-files';
export interface VaultOptions { readonly directory: string; readonly passphrase: string }
export interface Vault extends SecretStore {
  /** Atomic local registration/update; null means the reference must not exist. */
  compareAndSet(reference: string, expected: string | null, value: string): Promise<boolean>;
  changePassphrase(passphrase: string): Promise<void>;
  /** Creates a new private encrypted snapshot directory; never overwrites a destination. */
  backup(directory: string): Promise<void>;
  close(): Promise<void>;
}
const MAX_PLAINTEXT = 1024 * 1024, MAX_CIPHERTEXT = MAX_PLAINTEXT + 65536, MAX_KEY = 16384;
const LOCK_ID = 0x4158564c;
const keySchema = z.object({ version: z.literal(1), vaultId: z.uuid(), identity: z.string().max(1024) }).strict();
const dataSchema = z.object({ version: z.literal(1), vaultId: z.uuid(), revision: z.number().int().positive(),
  entries: z.array(z.tuple([z.string(), z.string()])).max(1024) }).strict();
type Snapshot = z.infer<typeof dataSchema>;

function passphrase(value: string) {
  if (typeof value !== 'string' || !value || value.includes('\0') || Buffer.byteLength(value, 'utf8') > 4096) throw new TypeError('Invalid vault passphrase');
}
function reference(value: string) {
  if (typeof value !== 'string' || !value || value.includes('\0') || value.length > 256) throw new TypeError('Invalid secret reference');
}
function secret(value: string) {
  if (typeof value !== 'string' || !value || value.includes('\0') || Buffer.byteLength(value, 'utf8') > 65536) throw new TypeError('Invalid secret value');
}
function serialize(snapshot: Snapshot) {
  if (snapshot.entries.length > 1024 || !Number.isSafeInteger(snapshot.revision)) throw new RangeError('Vault capacity/revision exceeded');
  const text = JSON.stringify(snapshot);
  if (Buffer.byteLength(text, 'utf8') > MAX_PLAINTEXT) throw new RangeError('Vault plaintext capacity exceeded');
  return text;
}
async function encryptData(identity: string, snapshot: Snapshot) {
  const text = serialize(snapshot), encrypter = new Encrypter();
  encrypter.addRecipient(await identityToRecipient(identity));
  const ciphertext = await encrypter.encrypt(text);
  if (ciphertext.length > MAX_CIPHERTEXT) throw new RangeError('Vault ciphertext capacity exceeded');
  return ciphertext;
}

async function lockDirectory(directory: string, create: boolean): Promise<Database> {
  const path = join(directory, 'lock.sqlite');
  if (create) await writePrivate(path, new Uint8Array());
  await privatePaths([path]);
  const db = new Database(path, { strict: true, create: false });
  try {
    db.run('PRAGMA busy_timeout = 0');
    db.run('BEGIN IMMEDIATE');
    const id = db.query<{ application_id: number }, []>('PRAGMA application_id').get()!.application_id;
    const version = db.query<{ user_version: number }, []>('PRAGMA user_version').get()!.user_version;
    if (id === 0 && version === 0 && db.query<{ count: number }, []>('SELECT COUNT(*) AS count FROM sqlite_schema').get()!.count === 0) {
      db.run(`PRAGMA application_id = ${LOCK_ID}`); db.run('PRAGMA user_version = 1');
      db.run('COMMIT'); db.run('BEGIN IMMEDIATE');
    } else if (id !== LOCK_ID || version !== 1) throw new Error('Unsupported vault lock database');
    return db;
  } catch (error) {
    db.close(true);
    if (error && typeof error === 'object' && 'code' in error && error.code === 'SQLITE_BUSY') throw new Error('Vault is locked by another owner');
    throw error;
  }
}
function release(db: Database) { try { db.run('ROLLBACK'); } finally { db.close(true); } }

function unlocked(directory: string, db: Database, initialIdentity: string, initialKey: Uint8Array, initial: Snapshot): Vault {
  let identity = initialIdentity, keyCiphertext = initialKey, revision = initial.revision;
  const vaultId = initial.vaultId;
  let entries = new Map(initial.entries), closing = false, faulted = false, queued = 0;
  let tail: Promise<void> = Promise.resolve(), closed: Promise<void> | undefined;
  function enqueue<T>(action: () => Promise<T>): Promise<T> {
    if (closing) return Promise.reject(new Error('Vault is closed'));
    if (faulted) return Promise.reject(new Error('Vault is faulted; close and reopen'));
    if (queued >= 32) return Promise.reject(new Error('Vault operation queue is full'));
    queued++;
    const result = tail.then(async () => {
      if (faulted) throw new Error('Vault is faulted; close and reopen');
      try { return await action(); }
      catch (error) { if (error instanceof VaultCommitIndeterminateError) faulted = true; throw error; }
    });
    tail = result.then(() => {}, () => {}).then(() => { queued--; });
    return result;
  }
  const snapshot = (values = entries, next = revision): Snapshot => ({ version: 1, vaultId, revision: next, entries: [...values] });
  async function commit(candidate: Map<string, string>) {
    const next = revision + 1;
    const ciphertext = await encryptData(identity, snapshot(candidate, next));
    await atomicReplace(join(directory, 'secrets.age'), ciphertext);
    entries = candidate; revision = next;
  }
  return {
    async get(key) { reference(key); return enqueue(async () => entries.get(key) ?? null); },
    async compareAndSet(key, expected, value) {
      reference(key); secret(value); if (expected !== null) secret(expected);
      return enqueue(async () => {
        if ((entries.get(key) ?? null) !== expected) return false;
        const candidate = new Map(entries); candidate.set(key, value); await commit(candidate); return true;
      });
    },
    async set(key, value) {
      reference(key); secret(value);
      return enqueue(async () => {
        if (entries.get(key) === value) return;
        const candidate = new Map(entries); candidate.set(key, value); await commit(candidate);
      });
    },
    async delete(key) {
      reference(key);
      return enqueue(async () => {
        if (!entries.has(key)) return;
        const candidate = new Map(entries); candidate.delete(key); await commit(candidate);
      });
    },
    async changePassphrase(value) {
      passphrase(value);
      return enqueue(async () => {
        const ciphertext = await keyOperation<Uint8Array>({ mode: 'seal', passphrase: value,
          plaintext: JSON.stringify({ version: 1, vaultId, identity }) });
        if (ciphertext.length > MAX_KEY) throw new RangeError('Vault key capacity exceeded');
        await atomicReplace(join(directory, 'key.age'), ciphertext); keyCiphertext = ciphertext;
      });
    },
    async backup(path) {
      return enqueue(async () => {
        const target = await privateDirectory(path, true), backupLock = await lockDirectory(target, true);
        try {
          await writePrivate(join(target, 'key.age'), keyCiphertext);
          await writePrivate(join(target, 'secrets.age'), await encryptData(identity, snapshot()));
          await privatePaths([join(target, 'key.age'), join(target, 'secrets.age')]);
          await syncDirectory(target);
        } finally { release(backupLock); }
      });
    },
    close() {
      if (closed) return closed;
      closing = true;
      closed = tail.then(() => { entries.clear(); identity = ''; keyCiphertext = new Uint8Array(); release(db); });
      return closed;
    },
  };
}

/** Explicit initialization. Never overwrites or repairs an existing directory. */
export async function createVault(options: VaultOptions): Promise<Vault> {
  passphrase(options.passphrase);
  const directory = await privateDirectory(options.directory, true), db = await lockDirectory(directory, true);
  try {
    const vaultId = crypto.randomUUID(), identity = await generateX25519Identity();
    const keyCiphertext = await keyOperation<Uint8Array>({ mode: 'seal', passphrase: options.passphrase,
      plaintext: JSON.stringify({ version: 1, vaultId, identity }) });
    const initial: Snapshot = { version: 1, vaultId, revision: 1, entries: [] };
    await writePrivate(join(directory, 'key.age'), keyCiphertext);
    await writePrivate(join(directory, 'secrets.age'), await encryptData(identity, initial));
    await privatePaths([join(directory, 'key.age'), join(directory, 'secrets.age')]);
    await syncDirectory(directory);
    return unlocked(directory, db, identity, keyCiphertext, initial);
  } catch (error) { release(db); throw error; }
}

/** Opening missing/corrupt/incomplete stores never initializes an empty replacement. */
export async function openVault(options: VaultOptions): Promise<Vault> {
  passphrase(options.passphrase);
  const directory = await privateDirectory(options.directory, false);
  await privatePaths(['lock.sqlite', 'key.age', 'secrets.age'].map(name => join(directory, name)));
  const db = await lockDirectory(directory, false);
  try {
    const keyCiphertext = await readPrivate(join(directory, 'key.age'), MAX_KEY);
    const dataCiphertext = await readPrivate(join(directory, 'secrets.age'), MAX_CIPHERTEXT);
    const keyText = await keyOperation<string>({ mode: 'unlock', passphrase: options.passphrase, ciphertext: keyCiphertext });
    let key: z.infer<typeof keySchema>, snapshot: Snapshot;
    try {
      const keyResult = keySchema.safeParse(JSON.parse(keyText));
      if (!keyResult.success) throw new Error(); key = keyResult.data;
      const decrypter = new Decrypter(); decrypter.addIdentity(key.identity);
      const plaintext = await decrypter.decrypt(dataCiphertext, 'text');
      if (Buffer.byteLength(plaintext, 'utf8') > MAX_PLAINTEXT) throw new Error();
      const result = dataSchema.safeParse(JSON.parse(plaintext));
      if (!result.success || result.data.vaultId !== key.vaultId) throw new Error();
      snapshot = result.data;
      const seen = new Set<string>();
      for (const [key, value] of snapshot.entries) { reference(key); secret(value); if (seen.has(key)) throw new Error(); seen.add(key); }
    } catch { throw new Error('Vault unlock failed or payload is invalid'); }
    return unlocked(directory, db, key.identity, keyCiphertext, snapshot);
  } catch (error) { release(db); throw error; }
}
