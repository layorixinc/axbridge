import type { CredentialLease } from '../identity/credentials';
import type { BridgeRegistration } from './model';
import type { BindingLease } from './ports';

export type BridgeAccess = 'allowed' | 'forbidden' | 'unpublished' | 'unavailable';

export interface BridgeMembership { isMember(bridgeId: string, principalId: string): boolean }

/** Platform entry policy only; application document/tool authorization is separate. */
export function evaluateBridgeAccess(
  registration: BridgeRegistration,
  lease: BindingLease | null,
  credential: CredentialLease,
  now: number,
  members?: BridgeMembership,
): BridgeAccess {
  const admitted = credential.principal.id === registration.ownerId || Boolean(members?.isMember(registration.id, credential.principal.id));
  if (credential.use !== 'agent' || !admitted
      || !credential.capabilities.includes('bridge:access') || !credential.bridgeIds.includes(registration.id)
      || credential.revoked.aborted || !Number.isFinite(credential.expiresAt) || credential.expiresAt <= now) {
    return 'forbidden';
  }
  if (!Number.isSafeInteger(registration.revision) || registration.revision < 1) return 'unavailable';
  if (registration.desiredState !== 'published') return 'unpublished';
  if (!lease || lease.invalidated.aborted) return 'unavailable';
  const binding = lease.binding;
  if (binding.bridgeId !== registration.id || binding.connectorId !== registration.connectorId
      || binding.bridgeRevision !== registration.revision || !Number.isSafeInteger(binding.generation)
      || binding.generation < 1 || !Number.isInteger(binding.forwardPort)
      || binding.forwardPort < 1 || binding.forwardPort > 65535) return 'unavailable';
  return 'allowed';
}
