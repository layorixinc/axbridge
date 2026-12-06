import type { ConnectorSession } from '../app/connector';
import { ConnectorFailure, connectorFailure } from './failure';

interface RecoveryOptions {
  signal: AbortSignal;
  renewalLeadMs: number;
  /** Resolves the renewed credential; its accessToken keeps a retiring predecessor's native heartbeats valid while it drains. */
  renew(): Promise<{ accessToken?: string } | unknown>;
  connect(): Promise<ConnectorSession>;
  report(event: string, fields: Record<string, string | number>): void;
}
const delays = [2000, 4000, 8000, 16000] as const;
/** Upper bound for serving in-flight predecessor requests; relay exchanges end by their own 120-second deadline. */
const DRAIN_MS = 125_000;
function pause(milliseconds: number, signal: AbortSignal): Promise<void> {
  return new Promise(resolve => {
    if (signal.aborted) { resolve(); return; }
    const done = () => { clearTimeout(timer); signal.removeEventListener('abort', done); resolve(); };
    const timer = setTimeout(done, milliseconds); signal.addEventListener('abort', done, { once: true });
  });
}
async function wait(session: ConnectorSession, lead: number, signal: AbortSignal): Promise<'renew' | ConnectorFailure> {
  const controller = new AbortController();
  try {
    return await Promise.race([
      session.closed,
      pause(Math.max(0, session.expiresAtMonotonicMs - performance.now() - lead), AbortSignal.any([signal, controller.signal]))
        .then(() => signal.aborted ? new ConnectorFailure('stopped', 'shutdown') : 'renew' as const),
    ]);
  } finally { controller.abort(); }
}
function fields(reason: ConnectorFailure): Record<string, string | number> {
  return { code: reason.code, phase: reason.phase, ...(reason.httpStatus === undefined ? {} : { httpStatus: reason.httpStatus }), ...(reason.reason === undefined ? {} : { reason: reason.reason }) };
}

/** Reconnect transport only. No application request/body is retained by this policy. */
export async function runConnectorRecovery(options: RecoveryOptions): Promise<void> {
  const { signal, report } = options;
  let session: ConnectorSession | undefined, reconnecting = false;
  /** Retiring predecessors: drained in the background; each renewal hands them the newest credential so their native heartbeats stay valid. */
  const draining = new Map<ConnectorSession, Promise<void>>();
  const retire = (predecessor: ConnectorSession, token?: string) => {
    const done = (token ? predecessor.adoptSuccessorToken(token).catch(() => {}) : Promise.resolve())
      .then(() => predecessor.stop(2000, DRAIN_MS)).catch(() => { report('connection_failed', { code: 'cleanup_failed', phase: 'shutdown', generation: predecessor.assignment.generation }); })
      .finally(() => { draining.delete(predecessor); });
    draining.set(predecessor, done);
  };
  const tokenOf = (renewed: unknown) => renewed && typeof renewed === 'object' && typeof (renewed as { accessToken?: unknown }).accessToken === 'string' ? (renewed as { accessToken: string }).accessToken : undefined;
  /** Host admission accepts the successor credential only for promoted-away generations, so active sessions never adopt early. */
  const refreshDraining = async (token: string | undefined) => { if (token) for (const retiring of draining.keys()) await retiring.adoptSuccessorToken(token).catch(() => {}); };
  async function stop() {
    const previous = session; session = undefined;
    if (previous) try { await previous.stop(2000); }
    catch {
      const reason = new ConnectorFailure('cleanup_failed', 'shutdown');
      report('connection_failed', fields(reason)); throw reason;
    }
  }
  try {
    while (!signal.aborted) {
      for (let attempt = 0; !signal.aborted && !session; attempt++) {
        if (reconnecting || attempt > 0) {
          const delayMs = delays[Math.max(0, attempt - 1)]!;
          report('reconnecting', { attempt: attempt + 1, delayMs });
          await pause(delayMs, signal); if (signal.aborted) return;
        }
        let phase: 'renew' | 'native' = 'renew';
        try {
          await options.renew(); if (signal.aborted) return;
          phase = 'native'; session = await options.connect(); await session.ready;
          if (signal.aborted) return;
          report('ready', { bridgeId: session.assignment.bridgeId, generation: session.assignment.generation });
        } catch (error) {
          const reason = connectorFailure(error, phase); await stop();
          if (signal.aborted) return;
          report('connection_failed', { ...fields(reason), attempt: attempt + 1 });
          if (!reason.retryable || attempt === delays.length) throw reason;
        }
      }
      if (signal.aborted || !session) return;
      const outcome = await wait(session, options.renewalLeadMs, signal);
      if (signal.aborted) { await stop(); return; }
      if (outcome === 'renew') {
        report('renewing', {}); reconnecting = false;
        // Overlap: the predecessor keeps serving while the successor is renewed, connected and confirmed.
        const predecessor = session; let successor: ConnectorSession | undefined, phase: 'renew' | 'native' = 'renew';
        try {
          const token = tokenOf(await options.renew()); if (signal.aborted) { await stop(); return; }
          phase = 'native'; successor = await options.connect(); await successor.ready;
          if (signal.aborted) { session = successor; await stop(); try { await predecessor.stop(2000); } catch { /* shutdown */ } return; }
          session = successor;
          report('ready', { bridgeId: successor.assignment.bridgeId, generation: successor.assignment.generation });
          await refreshDraining(token); // The host admits the newest credential for every retiring generation once the successor is confirmed.
          retire(predecessor, token);
        } catch (error) {
          const reason = connectorFailure(error, phase);
          if (successor) try { await successor.stop(2000); } catch { /* fall back to the predecessor shutdown below */ }
          await stop(); if (signal.aborted) return;
          report('connection_failed', { ...fields(reason), attempt: 1 });
          if (!reason.retryable) throw reason;
          reconnecting = true;
        }
      } else {
        await stop(); if (signal.aborted) return;
        report('disconnected', fields(outcome));
        if (!outcome.retryable) throw outcome;
        reconnecting = true;
      }
    }
  } finally { await stop(); await Promise.all([...draining]); }
}
