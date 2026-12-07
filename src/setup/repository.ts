import { Database } from 'bun:sqlite';
import { join } from 'node:path';
import { readdir, rm } from 'node:fs/promises';
import * as z from 'zod/v4';
import { createVault, openVault, type Vault } from '../secrets/vault';
import { privateDirectory, privatePaths, readPrivate, writePrivate, privateSqliteSync } from '../secrets/vault-files';
import { PublicationSchema, type Publication } from '../mcp/publication';
import { endpointSchema } from '../mcp/policy';
import { isPublicOrigin } from '../config/endpoints';
import { SetupError } from './contracts';
const metadataSchema = z.object({ version: z.literal(1), id: z.uuid(), displayName: z.string().min(1).max(100),
 hostOrigin: z.string().refine(isPublicOrigin), tunnelOrigin: z.string().refine(isPublicOrigin), endpoint: endpointSchema,
 /** Immutable like the endpoint: the one loopback origin whose web UI the connector may relay for app-host requests. */
 appOrigin: z.string().max(2048).refine(value => { try { const url = new URL(value); return url.origin === value && url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname) && Boolean(url.port); } catch { return false; } }).optional() }).strict();
const recordSchema = z.object({ version: z.literal(1), revision: z.number().int().positive().max(Number.MAX_SAFE_INTEGER), publication: PublicationSchema,
 upstreamBearerToken: z.string().min(1).max(16384).refine(value => !/[\u0000-\u0020\u007f]/.test(value)).optional() }).strict();
export type ProfileMetadata = z.infer<typeof metadataSchema>;
export type PublicationRecord = z.infer<typeof recordSchema>;
export interface ProfileHandle {
 metadata: ProfileMetadata; directory: string; vault: Vault;
 load(): Promise<PublicationRecord>;
 replace(revision: number, policy: Publication, token: string | undefined, replaceToken: boolean): Promise<PublicationRecord>;
 close(): Promise<void>;
}
const encode = (value: unknown) => new TextEncoder().encode(JSON.stringify(value));
async function ensure(path: string) { try { return await privateDirectory(path, true); } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e; return privateDirectory(path, false); } }
function idPath(root: string, id: string) { if (!z.uuid().safeParse(id).success) throw new SetupError(400, 'invalid_profile_id'); return join(root, id); }
function parseRecord(text: string | null): PublicationRecord {
 try { return recordSchema.parse(JSON.parse(text ?? '')); } catch { throw new SetupError(409, 'profile_corrupt'); }
}
function serialize(value: PublicationRecord) {
 const record = recordSchema.safeParse(value); if (!record.success) throw new SetupError(400, 'invalid_publication');
 const text = JSON.stringify(record.data); if (Buffer.byteLength(text) > 65536) throw new SetupError(413, 'profile_too_large'); return text;
}
export async function openSetupRepository(options: { directory: string }) {
 const directory = await ensure(options.directory), profiles = await ensure(join(directory, 'profiles'));
 const lockPath = join(directory, 'ownership.sqlite');
 try { await writePrivate(lockPath, new Uint8Array()); } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e; }
 privateSqliteSync(lockPath); await privatePaths([lockPath]); const db = new Database(lockPath);
 try { db.run('PRAGMA busy_timeout=0'); db.run('BEGIN IMMEDIATE'); } catch { db.close(); throw new SetupError(409, 'setup_already_running'); }
 const handles = new Map<string, ProfileHandle>(); let closed = false;
 const guard = () => { if (closed) throw new SetupError(503, 'setup_closed'); };
 async function metadata(id: string) {
  const path = await privateDirectory(idPath(profiles, id), false), file = join(path, 'metadata.json'); await privatePaths([file]);
  const result = metadataSchema.parse(JSON.parse(new TextDecoder().decode(await readPrivate(file, 8192))));
  if (result.id !== id) throw new Error('Metadata identity mismatch'); return result;
 }
 async function list() {
  guard(); const result: Array<{ id: string; metadata?: ProfileMetadata; code?: string }> = [];
  for (const entry of await readdir(profiles)) {
   if (!z.uuid().safeParse(entry).success) throw new SetupError(409, 'unexpected_profile_directory');
   await privateDirectory(idPath(profiles, entry), false);
   try { result.push({ id: entry, metadata: await metadata(entry) }); } catch { result.push({ id: entry, code: 'profile_incomplete_or_corrupt' }); }
  }
  return result;
 }
 function handle(meta: ProfileMetadata, path: string, vault: Vault): ProfileHandle {
  let ended = false;
  const active = () => { guard(); if (ended) throw new SetupError(409, 'profile_locked'); };
  const result: ProfileHandle = { metadata: meta, directory: path, vault,
   async load() { active(); return parseRecord(await vault.get('publication')); },
   async replace(expectedRevision, publication, upstreamBearerToken, replaceToken) {
    active(); const previous = await vault.get('publication'), current = parseRecord(previous);
    if (expectedRevision !== current.revision) throw new SetupError(409, 'revision_conflict');
    if (publication.endpoint !== meta.endpoint || publication.mode !== current.publication.mode) throw new SetupError(409, 'immutable_destination');
    const next: PublicationRecord = { version: 1, revision: current.revision + 1, publication,
     ...((replaceToken ? upstreamBearerToken : current.upstreamBearerToken) === undefined ? {} : { upstreamBearerToken: replaceToken ? upstreamBearerToken : current.upstreamBearerToken }) };
    if (!await vault.compareAndSet('publication', previous, serialize(next))) throw new SetupError(409, 'revision_conflict'); return next;
   },
   async close() { if (ended) return; await vault.close(); ended = true; handles.delete(meta.id); },
  }; handles.set(meta.id, result); return result;
 }
 return { list,
  async create(input: Omit<ProfileMetadata, 'version' | 'id'>, passphrase: string, publication: Publication, upstreamBearerToken?: string) {
   guard(); if ((await list()).length >= 32) throw new SetupError(409, 'profile_capacity');
   const meta = metadataSchema.parse({ ...input, version: 1, id: crypto.randomUUID() });
   if (publication.endpoint !== meta.endpoint) throw new SetupError(400, 'immutable_destination');
   const record: PublicationRecord = { version: 1, revision: 1, publication, ...(upstreamBearerToken === undefined ? {} : { upstreamBearerToken }) };
   const text = serialize(record), path = await privateDirectory(join(profiles, meta.id), true);
   await writePrivate(join(path, 'metadata.json'), encode(meta)); await privateDirectory(join(path, 'native-owned'), true);
   const vault = await createVault({ directory: join(path, 'vault'), passphrase });
   try { await vault.set('publication', text); return handle(meta, path, vault); } catch (e) { await vault.close(); throw e; }
  },
  async open(id: string, passphrase: string) {
   guard(); const path = idPath(profiles, id); if (handles.has(id)) throw new SetupError(409, 'profile_unlocked');
   let meta: ProfileMetadata; try { meta = await metadata(id); } catch { throw new SetupError(409, 'profile_incomplete_or_corrupt'); }
   let vault: Vault; try { vault = await openVault({ directory: join(path, 'vault'), passphrase }); } catch { throw new SetupError(403, 'unlock_failed'); }
   try { const record = parseRecord(await vault.get('publication')); if (record.publication.endpoint !== meta.endpoint) throw new Error(); return handle(meta, path, vault); }
   catch { await vault.close(); throw new SetupError(409, 'profile_corrupt'); }
  },
  async remove(id: string) { guard(); const path = idPath(profiles, id); if (handles.has(id)) throw new SetupError(409, 'profile_unlocked'); await privateDirectory(path, false); await rm(path, { recursive: true }); },
  async close() { if (closed) return; for (const handle of handles.values()) await handle.close(); closed = true; try { db.run('ROLLBACK'); } finally { db.close(); } },
 };
}
