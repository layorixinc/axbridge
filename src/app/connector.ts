import type { BindingAssignment } from '../bridge/model';
import type { ConnectorConfig } from '../config/connector';

export interface ConnectorSession {
  readonly assignment: BindingAssignment;
  /** Authenticated host binding acknowledgement, not merely a local frpc process start. */
  readonly ready: Promise<void>;
  /** Resolves after local process/relay cleanup, including spontaneous disconnect. */
  readonly closed: Promise<void>;
  stop(graceMs: number): Promise<void>;
}

/** Composition port only; no fake enrollment or process implementation is provided. */
export interface ConnectorApplication {
  /** Caller obtains local consent before submission; persist credentialRef, never token/plaintext credential. */
  enroll(input: { hostOrigin: string; token: string; approvedEndpoint: string }, signal: AbortSignal): Promise<ConnectorConfig>;
  connect(configuration: ConnectorConfig, signal: AbortSignal): Promise<ConnectorSession>;
}
