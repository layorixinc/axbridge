import { isBridgeId, type BindingAssignment } from '../bridge/model';
import type { BridgeCatalog } from '../bridge/ports';
import type { FrpAdmission } from './contracts';

/** Permission to request a native binding, not evidence that it has been installed. */
export interface FrpReservation {
  readonly assignment: BindingAssignment;
  readonly credentialId: string;
  /** After promotion: successor credentials of the same connector may keep the retiring proxy's heartbeats alive while it drains. */
  readonly successorCredentialIds?: readonly string[];
  readonly invalidated: AbortSignal;
}

export interface FrpReservations {
  /** Without a generation: the routed reservation. With one: that exact generation, including pending successors and retiring predecessors. */
  get(bridgeId: string, generation?: number): FrpReservation | null;
}

export function frpProxyName(bridgeId: string, generation: number): string {
  if (!isBridgeId(bridgeId) || !Number.isSafeInteger(generation) || generation < 1) throw new TypeError('Invalid proxy assignment');
  return `axbridge-${bridgeId}-${generation}`;
}

export function createFrpAdmission(dependencies: { bridges: BridgeCatalog; reservations: FrpReservations }): FrpAdmission {
  return {
    async authorize(credential, claim) {
      if (credential.use !== 'connector' || credential.revoked.aborted
          || !Number.isFinite(credential.expiresAt) || credential.expiresAt <= Date.now()
          || !credential.capabilities.includes('connector:connect') || !credential.bridgeIds.includes(claim.bridgeId)
          || claim.proxyType !== 'tcp' || !isBridgeId(claim.bridgeId)
          || !Number.isSafeInteger(claim.generation) || claim.generation < 1
          || !Number.isSafeInteger(claim.bridgeRevision) || claim.bridgeRevision < 1
          || !Number.isInteger(claim.forwardPort) || claim.forwardPort < 1 || claim.forwardPort > 65535) return false;
      const registration = dependencies.bridges.get(claim.bridgeId);
      const reservation = dependencies.reservations.get(claim.bridgeId, claim.generation);
      if (!registration || !reservation || reservation.invalidated.aborted
          || registration.desiredState !== 'published' || registration.ownerId !== credential.principal.id
          || registration.connectorId !== claim.connectorId || registration.revision !== claim.bridgeRevision
          || (reservation.credentialId !== credential.credentialId && !reservation.successorCredentialIds?.includes(credential.credentialId))) return false;
      const assigned = reservation.assignment;
      return assigned.bridgeId === claim.bridgeId && assigned.connectorId === claim.connectorId
        && assigned.bridgeRevision === claim.bridgeRevision && assigned.generation === claim.generation
        && assigned.forwardPort === claim.forwardPort;
    },
  };
}
