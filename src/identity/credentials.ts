export interface Principal {
  /** Issuer-qualified identity assigned by the verifier, never an actor/session label. */
  readonly id: string;
}

export type CredentialUse = 'browser' | 'agent' | 'connector';
export type Capability = 'bridge:access' | 'bridge:manage' | 'connector:connect';

export interface CredentialLease {
  readonly credentialId: string;
  readonly principal: Principal;
  readonly use: CredentialUse;
  readonly capabilities: readonly Capability[];
  readonly bridgeIds: readonly string[];
  /** Unix epoch milliseconds. Persist metadata, not this live signal. */
  readonly expiresAt: number;
  readonly revoked: AbortSignal;
}

export type PresentedCredential =
  | { readonly use: 'browser'; readonly session: string }
  | { readonly use: 'agent'; readonly authorization: string }
  | { readonly use: 'connector'; readonly token: string };

/** Port for a maintained identity implementation. No permissive default verifier exists. */
export interface CredentialVerifier {
  verify(presented: PresentedCredential): Promise<CredentialLease | null>;
}
