import { evaluateBridgeAccess, type BridgeMembership } from '../bridge/policy';
import type { BindingLease, BindingRegistry, BridgeCatalog } from '../bridge/ports';
import type { CredentialVerifier } from '../identity/credentials';
import type { BridgeProxyOptions } from '../transport/bridge-proxy';

export interface GatewayDependencies {
  readonly bridges: BridgeCatalog;
  readonly bindings: BindingRegistry;
  readonly credentials: CredentialVerifier;
  /** Owner-managed members admitted beside the owner; absent means owner-only. */
  readonly members?: BridgeMembership;
  /** Bounded route diagnostics (bridge, status, reason); never request bodies, headers or tokens. */
  readonly report?: (event: string, fields: Record<string, string | number>) => void;
  /** Mints a short-lived app-view grant for a principal admitted to a bridge (unified-address requests only). */
  readonly appViews?: { grant(input: { principalId: string; bridgeId: string; appHost: string }): string };
}

/** Capture one route generation, but recheck authority after async credential verification. */
export function createBridgeAuthorizer(
  dependencies: GatewayDependencies,
  expected: BindingLease,
  /** The app hostname when the request arrived at the unified address; grants are minted only then. */
  appHost?: string,
): BridgeProxyOptions['authorize'] {
  return async request => {
    const authorization = request.headers.authorization;
    if (!authorization) return null;
    const credential = await dependencies.credentials.verify({ use: 'agent', authorization });
    if (!credential) return null;
    const registration = dependencies.bridges.get(expected.binding.bridgeId);
    const current = dependencies.bindings.get(expected.binding.bridgeId);
    if (!registration || !current || current.invalidated !== expected.invalidated
        || current.upstreamAuthorization !== expected.upstreamAuthorization
        || current.binding.generation !== expected.binding.generation
        || current.binding.bridgeRevision !== expected.binding.bridgeRevision
        || current.binding.forwardPort !== expected.binding.forwardPort
        || current.binding.upstream !== expected.binding.upstream
        || evaluateBridgeAccess(registration, current, credential, Date.now(), dependencies.members) !== 'allowed') return null;
    return {
      credentialId: credential.credentialId,
      expiresAt: credential.expiresAt,
      revoked: AbortSignal.any([credential.revoked, current.invalidated]),
      principalId: credential.principal.id,
      ...(appHost && dependencies.appViews ? { appView: appHost + ' ' + dependencies.appViews.grant({ principalId: credential.principal.id, bridgeId: expected.binding.bridgeId, appHost }) } : {}),
    };
  };
}
