import { randomBytes } from 'node:crypto';
import type { BindingAssignment, BridgeRegistration } from '../bridge/model';
import type { BindingController, BindingLease, BridgeCatalog } from '../bridge/ports';
import type { CredentialLease } from '../identity/credentials';
import type { FrpReservations } from './admission';

export interface BindingTicket { readonly assignment: BindingAssignment; readonly secret: string }
interface Entry {
  assignment: BindingAssignment; credential: CredentialLease; invalid: AbortController;
  secret: string; lease: BindingLease | null; timer: Timer; release?: Promise<void>;
  /** Set at promotion: the predecessor may finish in-flight work until this monotonic time (credential expiry plus retire grace). */
  retireUntil?: number;
  /** Successor credentials admitted for this entry's heartbeats while it retires (newest last). */
  successorCredentialIds?: string[];
}
export interface BindingLifecycle extends BindingController {
  readonly reservations: FrpReservations;
  ticket(assignment: BindingAssignment, credentialId: string): BindingTicket | null;
  confirm(assignment: BindingAssignment): Promise<boolean>;
  invalidateAll(): void;
  sweep(): Promise<void>;
}
const equal = (a: BindingAssignment, b: BindingAssignment) => a.bridgeId === b.bridgeId && a.connectorId === b.connectorId
  && a.bridgeRevision === b.bridgeRevision && a.generation === b.generation && a.forwardPort === b.forwardPort;

export function createBindings(options: {
  bridges: BridgeCatalog; nextGeneration(): number;
  /** Legacy global list (tests); when portsFor is given it is consulted per bridge and the global list is ignored. */
  ports?: readonly number[];
  portsFor?(bridgeId: string): readonly number[];
  nativeOnline(assignment: BindingAssignment): Promise<boolean>;
  portClosed(port: number): Promise<boolean>;
  probe(ticket: BindingTicket): Promise<boolean>;
  withdrawalTimeoutMs: number;
  /** How long a promoted-away predecessor may keep serving after its credential expiry (drain bound). Revocation still ends it immediately. */
  retireGraceMs?: number;
  /** Bounded operational diagnostics: generation and reason only, no secrets. */
  report?(event: 'binding_invalidated' | 'binding_withdrawn', fields: { bridgeId: string; generation: number; reason: string }): void;
}): BindingLifecycle {
  const pool = options.ports ?? [];
  if ((!options.portsFor && !pool.length) || pool.length > 1024 || new Set(pool).size !== pool.length
      || pool.some(p => !Number.isInteger(p) || p < 1024 || p > 65535)
      || !Number.isSafeInteger(options.withdrawalTimeoutMs) || options.withdrawalTimeoutMs < 1
      || (options.retireGraceMs !== undefined && (!Number.isSafeInteger(options.retireGraceMs) || options.retireGraceMs < 0 || options.retireGraceMs > 300_000))) throw new TypeError('Invalid binding limits');
  /** active: routed lease per bridge. successors: one pending replacement per bridge. retiring: promoted-away predecessors still serving. */
  const entries = new Map<string, Entry>(), successors = new Map<string, Entry>(), retiring = new Set<Entry>(), busy = new Set<number>();
  let ended = false, allocating = false;
  const valid = (entry: Entry) => {
    const { assignment: a, credential: c } = entry, b = options.bridges.get(a.bridgeId);
    const alive = c.expiresAt > Date.now() || (entry.retireUntil !== undefined && performance.now() < entry.retireUntil);
    const allowed = !ended && !entry.invalid.signal.aborted && !c.revoked.aborted && alive
      && c.use === 'connector' && c.capabilities.includes('connector:connect') && c.bridgeIds.includes(a.bridgeId)
      && b?.desiredState === 'published' && b.ownerId === c.principal.id && b.connectorId === a.connectorId && b.revision === a.bridgeRevision;
    if (!allowed) entry.invalid.abort();
    return allowed;
  };
  const all = function* () { yield* entries.values(); yield* successors.values(); yield* retiring; };
  const reported = new WeakSet<Entry>();
  const reasonFor = (e: Entry) => {
    const { credential: c, assignment: a } = e, b = options.bridges.get(a.bridgeId);
    if (ended) return 'host_closing';
    if (c.revoked.aborted) return 'credential_revoked';
    if (c.expiresAt <= Date.now() && !(e.retireUntil !== undefined && performance.now() < e.retireUntil)) return e.retireUntil === undefined ? 'credential_expired' : 'retire_grace_exhausted';
    if (!b || b.desiredState !== 'published') return 'bridge_unpublished';
    if (b.ownerId !== c.principal.id || b.connectorId !== a.connectorId || b.revision !== a.bridgeRevision) return 'registration_changed';
    return e.invalid.signal.aborted ? 'invalidated' : 'unknown';
  };
  const entryFor = (a: BindingAssignment) => { for (const e of all()) if (equal(e.assignment, a)) return e; return null; };
  const revoke = (e: Entry) => { e.invalid.abort(); };
  return {
    reservations: { get(id, generation) {
      const e = generation === undefined ? entries.get(id) : [...all()].find(x => x.assignment.bridgeId === id && x.assignment.generation === generation);
      return e && valid(e) ? { assignment: e.assignment, credentialId: e.credential.credentialId, ...(e.successorCredentialIds ? { successorCredentialIds: [...e.successorCredentialIds] } : {}), invalidated: e.invalid.signal } : null;
    } },
    get(id) { const e = entries.get(id); return e && valid(e) ? e.lease : null; },
    ticket(a, id) { const e = entryFor(a); return e && e.credential.credentialId === id && valid(e) ? { assignment: e.assignment, secret: e.secret } : null; },
    invalidate(id) {
      const e = entries.get(id);
      for (const x of all()) if (x.assignment.bridgeId === id) revoke(x);
      return e ? e.assignment : null;
    },
    async provision(registration, credential) {
      if (ended || allocating) throw new Error('Binding slot unavailable');
      allocating = true;
      try {
        const previous = entries.get(registration.id), pendingSuccessor = successors.get(registration.id);
        if (pendingSuccessor) { if (valid(pendingSuccessor)) throw new Error('Binding slot unavailable'); await this.withdraw(pendingSuccessor.assignment); }
        let successorOf: Entry | undefined;
        if (previous) {
          if (valid(previous)) { if (!previous.lease) throw new Error('Binding slot unavailable'); successorOf = previous; }
          else await this.withdraw(previous.assignment);
        }
        const b = options.bridges.get(registration.id);
        if (!b || b.revision !== registration.revision || b.ownerId !== registration.ownerId || b.connectorId !== registration.connectorId) throw new Error('Stale registration');
        let port: number | undefined;
        const candidates = options.portsFor ? options.portsFor(b.id) : options.ports ?? [];
        for (const p of candidates) if (!busy.has(p) && await options.portClosed(p)) { port = p; break; }
        if (port === undefined) throw new Error('No available binding ports');
        const generation = options.nextGeneration();
        if (!Number.isSafeInteger(generation) || generation < 1) throw new Error('Invalid generation');
        const invalid = new AbortController();
        const e: Entry = { assignment: Object.freeze({ bridgeId: b.id, connectorId: b.connectorId, bridgeRevision: b.revision, generation, forwardPort: port }),
          credential, invalid, secret: randomBytes(32).toString('hex'), lease: null, timer: undefined! };
        if (!valid(e)) throw new Error('Connector not authorized');
        e.timer = setTimeout(() => revoke(e), Math.min(2_147_483_647, credential.expiresAt - Date.now())); e.timer.unref();
        const revoked = () => revoke(e);
        credential.revoked.addEventListener('abort', revoked, { once: true });
        invalid.signal.addEventListener('abort', () => { clearTimeout(e.timer); credential.revoked.removeEventListener('abort', revoked); }, { once: true });
        if (successorOf) successors.set(b.id, e); else entries.set(b.id, e);
        busy.add(port); return e.assignment;
      } finally { allocating = false; }
    },
    async confirm(a) {
      const e = entryFor(a);
      if (!e || !valid(e)) return false;
      try {
        if (!await options.nativeOnline(a) || !await options.probe({ assignment: a, secret: e.secret }) || entryFor(a) !== e || !valid(e)) return false;
        e.lease ??= { binding: Object.freeze({ ...a, upstream: `http://127.0.0.1:${a.forwardPort}/mcp` }), invalidated: e.invalid.signal, upstreamAuthorization: `Bearer ${e.secret}` };
        if (successors.get(a.bridgeId) === e) {
          // Promotion: route new requests to the successor; the predecessor keeps serving until withdrawn or invalidated.
          const predecessor = entries.get(a.bridgeId);
          successors.delete(a.bridgeId); entries.set(a.bridgeId, e);
          for (const old of retiring) if (old.assignment.bridgeId === a.bridgeId) (old.successorCredentialIds ??= []).push(e.credential.credentialId);
          if (predecessor) {
            predecessor.retireUntil = performance.now() + Math.max(0, predecessor.credential.expiresAt - Date.now()) + (options.retireGraceMs ?? 0);
            (predecessor.successorCredentialIds ??= []).push(e.credential.credentialId); retiring.add(predecessor);
            clearTimeout(predecessor.timer);
            predecessor.timer = setTimeout(() => revoke(predecessor), Math.min(2_147_483_647, Math.max(0, predecessor.credential.expiresAt - Date.now()) + (options.retireGraceMs ?? 0))); predecessor.timer.unref();
          }
        }
        return true;
      } catch { return false; }
    },
    async withdraw(a) {
      const e = entryFor(a); if (!e) throw new Error('Stale binding withdrawal');
      revoke(e);
      if (e.release) return e.release;
      const operation = (async () => {
        const until = Date.now() + options.withdrawalTimeoutMs;
        do {
          if (await options.portClosed(a.forwardPort)) {
            if (entries.get(a.bridgeId) === e) entries.delete(a.bridgeId);
            if (successors.get(a.bridgeId) === e) successors.delete(a.bridgeId);
            retiring.delete(e); busy.delete(a.forwardPort); return;
          }
          await Bun.sleep(20);
        } while (Date.now() < until);
        throw new Error('Native binding still active; port quarantined');
      })();
      e.release = operation;
      try { await operation; } finally { e.release = undefined; }
    },
    invalidateAll() { ended = true; for (const e of all()) revoke(e); },
    async sweep() {
      for (const e of [...all()]) {
        if (!valid(e)) { if (!reported.has(e)) { reported.add(e); options.report?.('binding_withdrawn', { bridgeId: e.assignment.bridgeId, generation: e.assignment.generation, reason: reasonFor(e) }); } void this.withdraw(e.assignment).catch(() => {}); continue; }
        if (e.lease && !await this.confirm(e.assignment)) { options.report?.('binding_invalidated', { bridgeId: e.assignment.bridgeId, generation: e.assignment.generation, reason: 'confirm_failed' }); revoke(e); }
      }
    },
  };
}
