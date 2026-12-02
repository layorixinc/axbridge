import type { ConnectorSession } from '../app/connector';
import { ConnectorFailure, connectorFailure } from './failure';

interface RecoveryOptions {
  signal: AbortSignal;
  renewalLeadMs: number;
  renew(): Promise<unknown>;
  connect(): Promise<ConnectorSession>;
  report(event: string, fields: Record<string, string | number>): void;
}
const delays = [2000, 4000, 8000, 16000] as const;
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
  return { code: reason.code, phase: reason.phase, ...(reason.httpStatus === undefined ? {} : { httpStatus: reason.httpStatus }) };
}

/** Reconnect transport only. No application request/body is retained by this policy. */
export async function runConnectorRecovery(options: RecoveryOptions): Promise<void> {
  const { signal, report } = options;
  let session: ConnectorSession | undefined, reconnecting = false;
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
      for (let attempt = 0; !signal.aborted; attempt++) {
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
          break;
        } catch (error) {
          const reason = connectorFailure(error, phase); await stop();
          if (signal.aborted) return;
          report('connection_failed', { ...fields(reason), attempt: attempt + 1 });
          if (!reason.retryable || attempt === delays.length) throw reason;
        }
      }
      if (signal.aborted || !session) return;
      const outcome = await wait(session, options.renewalLeadMs, signal);
      await stop(); if (signal.aborted) return;
      if (outcome === 'renew') { report('renewing', {}); reconnecting = false; }
      else {
        report('disconnected', fields(outcome));
        if (!outcome.retryable) throw outcome;
        reconnecting = true;
      }
    }
  } finally { await stop(); }
}
