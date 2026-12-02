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
  stop(graceMs: number): Promise<void>;
}

/** Composition port only; no fake enrollment or process implementation is provided. */
export interface ConnectorApplication {
  /** Caller obtains local consent before submission; persist credentialRef, never token/plaintext credential. */
  enroll(input: { hostOrigin: string; token: string; approvedEndpoint: string }, signal: AbortSignal): Promise<ConnectorConfig>;
  connect(configuration: ConnectorConfig, signal: AbortSignal): Promise<ConnectorSession>;
}
