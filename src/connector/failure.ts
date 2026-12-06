import { boundedJson } from '../tunnel/native-http';

export type ConnectorFailureCode = 'control_unavailable' | 'authorization_denied' | 'control_rejected' | 'invalid_control_response'
  | 'binding_unavailable' | 'native_exited' | 'native_startup_failed' | 'credential_expired' | 'stopped' | 'cleanup_failed' | 'operation_failed';
export type ConnectorFailurePhase = 'reserve' | 'status' | 'withdraw' | 'native' | 'credential' | 'renew' | 'storage' | 'shutdown';

/** Safe diagnostic data only. Never retain an upstream exception, response payload or credential. */
export class ConnectorFailure extends Error {
  readonly retryable: boolean;
  /** Bounded machine reason from the host or issuer (an OAuth error code or a host error code); never a message or payload. */
  readonly reason?: string;
  constructor(readonly code: ConnectorFailureCode, readonly phase: ConnectorFailurePhase, readonly httpStatus?: number, reason?: string) {
    super(code); this.name = 'ConnectorFailure'; if (reason && /^[a-z][a-z0-9_]{0,39}$/.test(reason)) this.reason = reason;
    this.retryable = code === 'control_unavailable' || code === 'binding_unavailable' || code === 'native_exited' || code === 'native_startup_failed';
  }
}
export function connectorFailure(error: unknown, phase: ConnectorFailurePhase): ConnectorFailure {
  for (let depth = 0; depth < 4; depth++) {
    if (error instanceof ConnectorFailure) return error;
    if (!error || typeof error !== 'object' || !('cause' in error)) break;
    error = error.cause;
  }
  return new ConnectorFailure('operation_failed', phase);
}
export async function checkConnectorResponse(response: Response, phase: ConnectorFailurePhase): Promise<Response> {
  if (response.ok) return response;
  let reason: string | undefined;
  if (response.headers.get('content-type')?.split(';')[0]?.trim() === 'application/json') {
    try {
      const reader = response.body?.getReader(); const parts: Uint8Array[] = []; let length = 0;
      if (reader) { for (;;) { const { value, done } = await reader.read(); if (done) break; length += value.length; if (length > 4096) { await reader.cancel(); break; } parts.push(value); } }
      const body = JSON.parse(Buffer.concat(parts).toString()) as Record<string, unknown>; const value = body?.error ?? body?.code; if (typeof value === 'string') reason = value;
    } catch { /* reason stays unknown */ }
  } else await response.body?.cancel().catch(() => {});
  throw new ConnectorFailure(response.status === 401 || response.status === 403 ? 'authorization_denied'
    : response.status === 429 || response.status >= 500 ? 'control_unavailable' : 'control_rejected', phase, response.status, reason);
}
export async function connectorJson(response: Response, phase: ConnectorFailurePhase): Promise<unknown> {
  await checkConnectorResponse(response, phase);
  try { return await boundedJson(response); } catch { throw new ConnectorFailure('invalid_control_response', phase); }
}
export async function fetchConnector(input: string | URL, init: RequestInit, phase: ConnectorFailurePhase, shutdown: AbortSignal): Promise<Response> {
  try { return await fetch(input, init); }
  catch { throw new ConnectorFailure(shutdown.aborted ? 'stopped' : 'control_unavailable', phase); }
}
