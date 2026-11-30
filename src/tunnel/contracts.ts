import type { BindingAssignment } from '../bridge/model';
import type { BindingController } from '../bridge/ports';
import type { CredentialLease } from '../identity/credentials';
import type { ManagedProcess } from '../runtime/contracts';

export interface FrpClaim extends BindingAssignment {
  readonly proxyType: string;
}

export interface FrpAdmission {
  /** Credential must be verified for connector use before this check.
   * Compare owner, bridge, generation, proxy type and assigned port; client metadata is not identity.
   */
  authorize(credential: CredentialLease & { readonly use: 'connector' }, claim: FrpClaim): Promise<boolean>;
}

/** Adapter contract only: no bundled native engine or permissive admission implementation yet. */
export interface HostTunnel {
  readonly bindings: BindingController;
  readonly process: ManagedProcess;
}
