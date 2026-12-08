import { join } from 'node:path';
import { readdir } from 'node:fs/promises';
import { openSetupRepository, type ProfileHandle } from './repository';
import { SetupError, type SetupBackend, type SetupProfile } from './contracts';
import { importToolManifest } from '../mcp/manifest';
import { discoverTools, openPublication, testPublication } from '../mcp/publication';
import { createConnectorStore } from '../storage/connector-store';
import { enrollConnector, renewConnector, ConnectorEnrollmentError } from '../connector/client';
import { connectNativeConnector } from '../connector/runtime';
import { runConnectorRecovery } from '../connector/recovery';
import { connectorFailure } from '../connector/failure';
import { createProcessSupervisor } from '../runtime/supervisor';
import type { NativeAssets } from '../runtime/contracts';
import { privateDirectory } from '../secrets/vault-files';
type Running = { controller: AbortController; done: Promise<void> };
export async function createSetupBackend(options: { directory: string; signal: AbortSignal;
 assets(directory: string): Promise<NativeAssets>; allowLoopbackHttp?: boolean; renewalLeadMs?: number;
 /** Bounded progress/failure diagnostics per profile (status, code, phase, HTTP status, generation); never secrets or payloads. */
 report?(event: string, fields: Record<string, string | number>): void }) {
 const repository = await openSetupRepository({ directory: options.directory });
 const unlocked = new Map<string, ProfileHandle>(), running = new Map<string, Running>();
 const states = new class extends Map<string, Partial<SetupProfile>> { override set(id: string, value: Partial<SetupProfile>) { options.report?.('profile_' + (value.status ?? 'update'), { profileId: id, ...Object.fromEntries(Object.entries(value).filter(([k, v]) => k !== 'status' && (typeof v === 'string' || typeof v === 'number'))) as Record<string, string | number> }); return super.set(id, value); } }();
 const actions = new Map<string, Set<{ controller: AbortController; done: Promise<void> }>>();
 let tail: Promise<unknown> = Promise.resolve(), closed = false;
 function locked<T>(action: () => Promise<T>): Promise<T> {
  const result = tail.then(() => { if (closed || options.signal.aborted) throw new SetupError(503, 'setup_closed'); return action(); });
  tail = result.catch(() => {}); return result;
 }
 function handle(id: string) { const value = unlocked.get(id); if (!value) throw new SetupError(409, 'profile_locked'); return value; }
 async function profile(id: string): Promise<SetupProfile> {
  const entry = (await repository.list()).find(item => item.id === id); if (!entry) throw new SetupError(404, 'profile_not_found');
  const h = unlocked.get(id), record = h ? await h.load() : undefined;
  // Enrolled means a host connector credential exists in the vault; without it the profile can only be removed and recreated with a fresh token.
  let enrolled: boolean | undefined;
  if (h) { const store = createConnectorStore(h.vault, 'connector'); try { enrolled = (await store.read()) !== null; } finally { await store.close(); } }
  return { id, ...(enrolled !== undefined ? { enrolled } : {}), displayName: entry.metadata?.displayName ?? 'Incomplete profile', hostOrigin: entry.metadata?.hostOrigin,
   tunnelOrigin: entry.metadata?.tunnelOrigin, endpoint: entry.metadata?.endpoint, ...(entry.metadata?.appOrigin ? { appOrigin: entry.metadata.appOrigin } : {}), revision: record?.revision ?? null,
   ...(record ? { publication: record.publication } : {}), status: h ? 'stopped' : 'locked', ...(entry.code ? { code: entry.code } : {}), ...states.get(id) };
 }
 async function stop(id: string) {
  const active = actions.get(id); if (active) { for (const item of active) item.controller.abort(); await Promise.all([...active].map(item => item.done)); }
  const run = running.get(id); if (run) { run.controller.abort(); await run.done; running.delete(id); }
  states.set(id, { status: 'stopped' });
 }
 async function token(profileId: string | undefined, endpoint: string, supplied: string | undefined) {
  if (supplied !== undefined || !profileId) return supplied;
  const h = handle(profileId); if (h.metadata.endpoint !== endpoint) throw new SetupError(403, 'immutable_destination');
  return (await h.load()).upstreamBearerToken;
 }
 async function scoped<T>(id: string | undefined, endpoint: string, supplied: string | undefined, signal: AbortSignal, action: (signal: AbortSignal, token?: string) => Promise<T>) {
  const key = id ?? 'unsaved';
  const entry = await locked(async () => {
   const credential = await token(id, endpoint, supplied), controller = new AbortController(), finished = Promise.withResolvers<void>();
   const item = { controller, done: finished.promise }; let group = actions.get(key);
   if (!group) { group = new Set(); actions.set(key, group); } group.add(item);
   return { credential, controller, finished, item };
  });
  try { const combined = AbortSignal.any([signal, entry.controller.signal, options.signal]); combined.throwIfAborted(); return await action(combined, entry.credential); }
  finally { entry.finished.resolve(); const group = actions.get(key); group?.delete(entry.item); if (!group?.size) actions.delete(key); }
 }
 const backend: SetupBackend = {
  list: () => locked(async () => { const entries = await repository.list(); return Promise.all(entries.map(entry => profile(entry.id))); }),
  discover: (input, signal) => {
   if (!input.consent) return Promise.reject(new SetupError(403, 'destination_consent_required'));
   return scoped(input.profileId, input.endpoint, input.bearerToken, signal, (signal, bearer) => discoverTools(input.endpoint, signal, bearer));
  },
  manifest: (input, signal) => {
   if (!input.consent) return Promise.reject(new SetupError(403, 'destination_consent_required'));
   let origin: string; try { origin = new URL(input.url).origin; } catch { return Promise.reject(new SetupError(400, 'manifest_origin_rejected')); }
   return scoped(undefined, origin + '/', undefined, signal, async signal => {
    try { return await importToolManifest(input.url, signal); }
    catch (e) { throw new SetupError(400, e instanceof Error && /^manifest_[a-z_]+$/.test(e.message) ? e.message : 'manifest_rejected'); }
   });
  },
  create: (input, signal) => locked(async () => {
   if (!input.consent || input.passphrase !== input.confirmPassphrase) throw new SetupError(400, 'invalid_consent_or_passphrase');
   if (!options.allowLoopbackHttp && [input.hostOrigin, input.tunnelOrigin].some(value => !value.startsWith('https://'))) throw new SetupError(400, 'https_required');
   if (input.appOrigin !== undefined && (!input.appConsent || new URL(input.appOrigin).origin !== new URL(input.publication.endpoint).origin)) throw new SetupError(400, 'app_origin_consent_required');
   const h = await repository.create({ displayName: input.displayName, hostOrigin: input.hostOrigin, tunnelOrigin: input.tunnelOrigin, endpoint: input.publication.endpoint, ...(input.appOrigin ? { appOrigin: input.appOrigin } : {}) }, input.passphrase, input.publication, input.upstreamBearerToken);
   unlocked.set(h.metadata.id, h); const store = createConnectorStore(h.vault, 'connector');
   try { await enrollConnector({ store, hostOrigin: input.hostOrigin, enrollmentToken: input.enrollmentToken, approvedEndpoint: input.publication.endpoint, signal, allowLoopbackHttp: options.allowLoopbackHttp });
    states.set(h.metadata.id, { status: 'registered' });
   } catch (e) { states.set(h.metadata.id, { status: 'failed', code: e instanceof ConnectorEnrollmentError ? 'enrollment_cleanup_' + e.remoteCleanup : 'enrollment_failed_inspect_host',
     // Bounded reason only (error class and message head); never the token, passphrase or response bodies.
     reason: (e instanceof Error ? e.message : 'unknown').slice(0, 120) }); }
   finally { await store.close(); } return profile(h.metadata.id);
  }),
  unlock: (input) => locked(async () => { if (unlocked.has(input.id)) throw new SetupError(409, 'profile_unlocked');
   unlocked.set(input.id, await repository.open(input.id, input.passphrase)); states.delete(input.id); return profile(input.id); }),
  update: (input) => locked(async () => {
   if (!input.consent) throw new SetupError(403, 'destination_consent_required'); const h = handle(input.id);
   if (!(await profile(input.id)).enrolled) throw new SetupError(409, 'enrollment_incomplete_remove_profile');
   if ((await h.load()).revision !== input.expectedRevision) throw new SetupError(409, 'revision_conflict');
   await stop(input.id); await h.replace(input.expectedRevision, input.publication, input.upstreamBearerToken, input.replaceUpstreamSecret); return profile(input.id);
  }),
  start: (input) => locked(async () => {
   const h = handle(input.id); if (running.has(input.id)) throw new SetupError(409, 'profile_already_running');
   const owned = await privateDirectory(join(h.directory, 'native-owned'), false);
   if ((await readdir(owned)).some(name => /^(frpc|frps)-.*\.(json|jwt)$/.test(name))) throw new SetupError(409, 'native_cleanup_pending');
   const record = await h.load(), controller = new AbortController(), signal = AbortSignal.any([controller.signal, options.signal]);
   const store = createConnectorStore(h.vault, 'connector');
   let publication: Awaited<ReturnType<typeof openPublication>> | undefined;
   try {
    if (!await store.read()) throw new SetupError(409, 'enrollment_incomplete_remove_profile');
    const assets = await options.assets(h.directory);
    publication = await openPublication({ policy: record.publication, bearerToken: record.upstreamBearerToken, signal, ...(h.metadata.appOrigin ? { appView: { origin: h.metadata.appOrigin } } : {}) });
    states.set(input.id, { status: 'connecting' });
    const done = (async () => {
     try {
      await runConnectorRecovery({ signal, renewalLeadMs: options.renewalLeadMs ?? 30000,
       renew: () => renewConnector({ store, signal, allowLoopbackHttp: options.allowLoopbackHttp }),
       connect: () => connectNativeConnector({ store, assets, supervisor: createProcessSupervisor(), directory: owned,
        controlOrigin: h.metadata.hostOrigin, tunnelOrigin: h.metadata.tunnelOrigin, allowLoopbackHttp: options.allowLoopbackHttp, signal, publication,
        ...(h.metadata.appOrigin ? { app: { origin: h.metadata.appOrigin } } : {}) }),
       report(event, fields) {
        const status = event === 'ready' ? 'ready' : event === 'renewing' ? 'renewing' : event === 'reconnecting' ? 'reconnecting' : event === 'connection_failed' ? 'failed' : 'connecting';
        states.set(input.id, { status, ...(typeof fields.generation === 'number' ? { generation: fields.generation } : {}),
         ...(typeof fields.bridgeId === 'string' ? { bridgeId: fields.bridgeId } : {}), ...(typeof fields.code === 'string' ? { code: fields.code } : {}),
         ...(typeof fields.phase === 'string' ? { phase: fields.phase } : {}), ...(typeof fields.httpStatus === 'number' ? { httpStatus: fields.httpStatus } : {}), ...(typeof fields.reason === 'string' ? { reason: fields.reason } : {}) });
       },
      });
     } catch (e) { const reason = connectorFailure(e, 'native'); states.set(input.id, { status: 'failed', code: reason.code, phase: reason.phase, ...(reason.httpStatus === undefined ? {} : { httpStatus: reason.httpStatus }), ...(reason.reason === undefined ? {} : { reason: reason.reason }) }); }
     finally { await publication!.close(); await store.close(); running.delete(input.id); }
    })();
    running.set(input.id, { controller, done }); void done.catch(() => states.set(input.id, { status: 'failed', code: 'cleanup_failed' }));
   } catch (e) { controller.abort(); await publication?.close(); await store.close(); throw e; }
   return profile(input.id);
  }),
  stop: (input) => locked(async () => { handle(input.id); await stop(input.id); return profile(input.id); }),
  lock: (input) => locked(async () => { const h = handle(input.id); await stop(input.id); await h.close(); unlocked.delete(input.id); states.delete(input.id); return profile(input.id); }),
  remove: (input) => locked(async () => { if (!input.confirm) throw new SetupError(403, 'removal_confirmation_required');
   await stop(input.id); await unlocked.get(input.id)?.close(); unlocked.delete(input.id); await repository.remove(input.id); states.delete(input.id); }),
  test: (input, signal) => {
   if (!input.consent) return Promise.reject(new SetupError(403, 'destination_consent_required'));
   return scoped(input.profileId, input.publication.endpoint, input.bearerToken, signal, (signal, bearerToken) =>
    testPublication({ policy: input.publication, name: input.name, args: input.args, confirmWrite: input.confirmWrite, bearerToken, signal }));
  },
 };
 let closing: Promise<void> | undefined;
 function close() { return closing ??= (async () => { closed = true; await tail; for (const id of new Set([...actions.keys(), ...running.keys()])) await stop(id); await repository.close(); unlocked.clear(); })(); }
 return { backend, close };
}
