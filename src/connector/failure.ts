import { boundedJson } from '../tunnel/native-http';

export type ConnectorFailureCode = 'control_unavailable' | 'authorization_denied' | 'control_rejected' | 'invalid_control_response'
  | 'binding_unavailable' | 'native_exited' | 'native_startup_failed' | 'credential_expired' | 'stopped' | 'cleanup_failed' | 'operation_failed';
export type ConnectorFailurePhase = 'reserve' | 'status' | 'withdraw' | 'native' | 'credential' | 'renew' | 'storage' | 'shutdown';

/** Safe diagnostic data only. Never retain an upstream exception, response payload or credential. */
export class ConnectorFailure extends Error {
  readonly retryable: boolean;
  constructor(readonly code: ConnectorFailureCode, readonly phase: ConnectorFailurePhase, readonly httpStatus?: number) {
    super(code); this.name = 'ConnectorFailure';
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
  await response.body?.cancel().catch(() => {});
  throw new ConnectorFailure(response.status === 401 || response.status === 403 ? 'authorization_denied'
    : response.status === 429 || response.status >= 500 ? 'control_unavailable' : 'control_rejected', phase, response.status);
}
export async function connectorJson(response: Response, phase: ConnectorFailurePhase): Promise<unknown> {
  await checkConnectorResponse(response, phase);
  try { return await boundedJson(response); } catch { throw new ConnectorFailure('invalid_control_response', phase); }
}
export async function fetchConnector(input: string | URL, init: RequestInit, phase: ConnectorFailurePhase, shutdown: AbortSignal): Promise<Response> {
  try { return await fetch(input, init); }
  catch { throw new ConnectorFailure(shutdown.aborted ? 'stopped' : 'control_unavailable', phase); }
}
