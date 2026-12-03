import type { BindingAssignment } from '../bridge/model';
import type { ConnectorConfig } from '../config/connector';
import type { ConnectorFailure } from '../connector/failure';

export interface ConnectorSession {
  readonly assignment: BindingAssignment;
  /** Process-local host-authorized deadline; never persist or compare with Date.now(). */
  readonly expiresAtMonotonicMs: number;
  /** Authenticated host binding acknowledgement, not merely a local frpc process start. */
  readonly ready: Promise<void>;
  /** Typed reason, resolved only after local process/relay cleanup. */
  readonly closed: Promise<ConnectorFailure>;
  /** drainMs > 0 keeps serving in-flight relay requests (no new admissions arrive after promotion) until they end, the bound expires or the caller cancels. */
  stop(graceMs: number, drainMs?: number): Promise<void>;
  /** While draining, the native process heart-beats with the newest enrollment credential (host admission is explicit per generation). */
  adoptSuccessorToken(accessToken: string): Promise<void>;
}

/** Composition port only; no fake enrollment or process implementation is provided. */
export interface ConnectorApplication {
  /** Caller obtains local consent before submission; persist credentialRef, never token/plaintext credential. */
  enroll(input: { hostOrigin: string; token: string; approvedEndpoint: string }, signal: AbortSignal): Promise<ConnectorConfig>;
  connect(configuration: ConnectorConfig, signal: AbortSignal): Promise<ConnectorSession>;
}
