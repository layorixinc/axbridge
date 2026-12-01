import type { BindingAssignment, BridgeDefinition, BridgeRegistration, ReadyBinding } from './model';
import type { CredentialLease } from '../identity/credentials';

export type BridgeSaveResult =
  | { readonly saved: true; readonly registration: BridgeRegistration }
  | { readonly saved: false; readonly current: BridgeRegistration | null };

export interface BridgeCatalog {
  /** Current policy snapshot; implementations must not return a stale authorization cache. */
  get(id: string): BridgeRegistration | null;
}

export interface BridgeRepository extends BridgeCatalog {
  /** Atomically compare revision and assign revision + 1 (create starts at 1).
   * null means create-only. Matching-revision owner/connector changes reject with TypeError.
   * A revision conflict changes nothing and returns the current record; database failures reject.
   */
  save(definition: BridgeDefinition, expectedRevision: number | null): Promise<BridgeSaveResult>;
}

export interface BindingLease {
  readonly binding: ReadyBinding;
  /** Abort before replacing policy/generation or acknowledging disconnect/withdrawal. */
  readonly invalidated: AbortSignal;
  /** Optional live upstream credential, resolved by trusted registration code; never serialized. */
  readonly upstreamAuthorization?: string;
}

export interface BindingRegistry {
  /** null until the authenticated connector owns the current frps binding. */
  get(bridgeId: string): BindingLease | null;
}

export interface BindingController extends BindingRegistry {
  /** Reserve a bounded host-owned port and a fresh generation; does not imply readiness. */
  provision(registration: BridgeRegistration, credential: CredentialLease): Promise<BindingAssignment>;
  /** Abort active access synchronously and return the exact old assignment, including quarantined entries. */
  invalidate(bridgeId: string): BindingAssignment | null;
  /** Invalidate admission immediately; resolve only after the native binding is inactive.
   * On failure keep the lease invalid and do not recycle its port.
   */
  withdraw(assignment: BindingAssignment): Promise<void>;
}
