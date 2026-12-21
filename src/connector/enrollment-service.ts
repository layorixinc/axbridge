import { randomBytes } from 'node:crypto';
import * as z from 'zod/v4';
import type { BridgeCatalog } from '../bridge/ports';
import type { CredentialAuthority, VerifiedIssuerToken } from '../identity/authority';
import type { CredentialCatalog, CredentialDefinition } from '../identity/records';
import { credentialPrincipalId } from '../identity/records';
import type { SecretStore } from '../secrets/store';
import { ConnectorCredentialSchema, parseConnectorCredential, type EnrollmentResult } from '../wire/contracts';
import { EnrollmentError, enrollmentHash, type EnrollmentOperation, type EnrollmentRepository } from './enrollment-records';
import { IssuerProvisionError, type ConnectorIssuer } from './issuer';

const inviteSchema = z.object({ requestId: z.uuid(), bridgeId: z.string(), ttlSeconds: z.number().int().min(1).max(600) }).strict();
export function createEnrollmentService(options: {
  catalog: CredentialCatalog; enrollments: EnrollmentRepository; authority: CredentialAuthority;
  bridges: BridgeCatalog; vault: SecretStore; issuer: ConnectorIssuer; maxPending?: number;
  /** Delegated grant length for new enrollments and extensions; 0 means no end. Default 90. */
  connectorGrantDays?: number;
}) {
  const { catalog, enrollments, authority, bridges, vault, issuer } = options;
  const maximum = options.maxPending ?? 4;
  if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > 32) throw new TypeError('Invalid enrollment concurrency');
  const grantDays = options.connectorGrantDays ?? 90;
  if (!Number.isSafeInteger(grantDays) || grantDays < 0 || grantDays > 3650) throw new TypeError('Invalid connector grant days');
  const grantEnd = (now: number) => grantDays === 0 ? null : now + grantDays * 86_400_000;
  const capped = (grant: number | null, tokenExpiresAt: number) => grant === null ? tokenExpiresAt : Math.min(grant, tokenExpiresAt);
  let pending = 0;
  function bridge(op: Pick<EnrollmentOperation, 'bridgeId' | 'connectorId' | 'bridgeRevision' | 'owner'>, exact: boolean) {
    const current = bridges.get(op.bridgeId);
    if (!current || current.ownerId !== credentialPrincipalId(op.owner) || current.connectorId !== op.connectorId || (exact && current.revision !== op.bridgeRevision))
      throw new EnrollmentError(409, 'bridge_registration_changed');
  }
  /** '*' records reach every bridge the owner principal currently owns; explicit lists stay literal. */
  const inScope = (record: { bridgeIds: readonly string[]; owner: { issuer: string; subject: string } }, bridgeId: string) =>
    record.bridgeIds.includes('*') ? bridges.get(bridgeId)?.ownerId === credentialPrincipalId(record.owner) : record.bridgeIds.includes(bridgeId);
  function creator(op: EnrollmentOperation) {
    const current = catalog.get(op.creatorCredentialId), now = Date.now();
    if (!current || current.revokedAt !== null || current.use !== 'agent' || current.expiresAt <= now || op.creatorExpiresAt <= now
      || !current.capabilities.includes('bridge:manage') || !inScope(current, op.bridgeId)
      || credentialPrincipalId(current.owner) !== credentialPrincipalId(op.owner)) throw new EnrollmentError(403, 'creator_no_longer_authorized', op.operationId);
    bridge(op, true);
  }
  async function manage(authorization: string, bridgeId: string) {
    const lease = await authority.verify({ use: 'agent', authorization });
    if (!lease) throw new EnrollmentError(401, 'owner_authentication_required');
    const current = bridges.get(bridgeId), record = catalog.get(lease.credentialId);
    if (!record || !current || lease.revoked.aborted || !lease.capabilities.includes('bridge:manage') || !lease.bridgeIds.includes(bridgeId)
      || current.ownerId !== lease.principal.id) throw new EnrollmentError(403, 'bridge_management_forbidden');
    return { lease, current, owner: record.owner };
  }
  async function cleanup(id: string) {
    let op = enrollments.get(id); if (!op) throw new EnrollmentError(404, 'enrollment_not_found');
    let localCleanup: 'complete' | 'pending' = 'complete';
    try {
      if (op.client && op.issuerCleanup !== 'deleted') { await issuer.remove(op.client); enrollments.cleaned(id); }
    } catch { /* Local access is already denied; expose the durable unknown issuer-cleanup outcome. */ }
    op = enrollments.get(id)!;
    try {
      await vault.delete(op.bundleRef);
      if (op.client && op.issuerCleanup === 'deleted') await vault.delete(op.client.managementRef);
    } catch { localCleanup = 'pending'; }
    return { issuerCleanup: op.issuerCleanup, localCleanup };
  }
  function token(authorization: string) {
    const match = /^Bearer ([^\s]+)$/i.exec(authorization);
    if (!match) throw new EnrollmentError(401, 'connector_authentication_required'); return match[1]!;
  }
  function proof(value: VerifiedIssuerToken | null) {
    if (!value || value.iss !== issuer.issuer || value.aud !== issuer.resource || !value.client_id || !value.scope.split(/\s+/).includes('connector:connect'))
      throw new EnrollmentError(401, 'issuer_token_invalid');
    return value;
  }
  return {
    async invite(authorization: string, input: unknown) {
      const parsed = inviteSchema.safeParse(input); if (!parsed.success) throw new EnrollmentError(400, 'invalid_invitation_request');
      const request = parsed.data, permission = await manage(authorization, request.bridgeId);
      if (pending >= maximum) throw new EnrollmentError(429, 'enrollment_busy');
      const now = Date.now(), enrollmentToken = 'axenr1_' + randomBytes(32).toString('base64url');
      const operation = enrollments.begin({ operationId: request.requestId, tokenHash: enrollmentHash(enrollmentToken),
        bridgeId: request.bridgeId, connectorId: permission.current.connectorId, bridgeRevision: permission.current.revision,
        owner: permission.owner, creatorCredentialId: permission.lease.credentialId, creatorExpiresAt: permission.lease.expiresAt,
        expiresAt: Math.min(now + request.ttlSeconds * 1000, permission.lease.expiresAt), grantExpiresAt: grantEnd(now),
        credentialId: crypto.randomUUID(), bundleRef: `enrollment-bundle:${request.requestId}` }, now);
      pending++;
      try {
        const issued = await issuer.provision(operation.operationId, value => enrollments.attachClient(operation.operationId, value));
        const verified = proof(await authority.inspectIssuerToken('connector', issued.accessToken));
        if (verified.client_id !== issued.clientId || issued.issuer !== issuer.issuer || issued.resource !== issuer.resource) throw new EnrollmentError(502, 'issuer_client_mismatch', operation.operationId);
        creator(operation);
        const expiresAt = capped(operation.grantExpiresAt, verified.exp * 1000);
        const definition: CredentialDefinition = { credentialId: operation.credentialId, issuer: verified.iss, subject: verified.sub, tokenId: verified.jti,
          owner: operation.owner, use: 'connector', audience: verified.aud, capabilities: ['connector:connect'], bridgeIds: [operation.bridgeId], expiresAt };
        const bundle = ConnectorCredentialSchema.parse({ version: 1, credentialId: operation.credentialId, accessToken: issued.accessToken,
          expiresAt, issuer: issued.issuer, resource: issued.resource, clientId: issued.clientId, clientSecret: issued.clientSecret });
        await vault.set(operation.bundleRef, JSON.stringify(bundle)); creator(operation);
        enrollments.issued(operation.operationId, definition, verified.iat);
        return { version: 1 as const, operationId: operation.operationId, enrollmentToken, expiresAt: enrollments.get(operation.operationId)!.expiresAt };
      } catch (error) {
        try { enrollments.fail(operation.operationId, error instanceof EnrollmentError || (error instanceof IssuerProvisionError && error.outcome === 'rejected') ? 'failed' : 'indeterminate');
          await cleanup(operation.operationId);
        } catch { throw new EnrollmentError(503, 'enrollment_outcome_unknown', operation.operationId); }
        if (error instanceof EnrollmentError) throw error;
        throw new EnrollmentError(503, 'issuer_provisioning_failed', operation.operationId);
      } finally { pending--; }
    },
    async redeem(enrollmentToken: string): Promise<EnrollmentResult> {
      const op = enrollments.byToken(enrollmentToken);
      if (!op) throw new EnrollmentError(401, 'invalid_enrollment_token');
      if (op.state !== 'issued') throw new EnrollmentError(409, 'enrollment_already_used', op.operationId);
      if (op.expiresAt <= Date.now()) throw new EnrollmentError(410, 'enrollment_expired', op.operationId);
      creator(op);
      const text = await vault.get(op.bundleRef); if (!text) throw new EnrollmentError(409, 'enrollment_bundle_unavailable', op.operationId);
      const bundle = parseConnectorCredential(text);
      const verified = proof(await authority.inspectIssuerToken('connector', bundle.accessToken));
      if (!op.definition || bundle.credentialId !== op.credentialId || bundle.expiresAt !== op.definition.expiresAt || bundle.clientId !== op.client?.clientId
        || verified.iss !== op.definition.issuer || verified.sub !== op.definition.subject || verified.jti !== op.definition.tokenId)
        throw new EnrollmentError(409, 'enrollment_bundle_mismatch', op.operationId);
      creator(op); const registered = enrollments.redeem(enrollmentToken, Date.now());
      return { version: 1, bridgeId: op.bridgeId, connectorId: op.connectorId, credential: text, expiresAt: registered.expiresAt, connection: 'registered' };
    },
    async recent(authorization: string, bridgeId: string) {
      const permission = await manage(authorization, bridgeId);
      return enrollments.recent(bridgeId).filter(op => credentialPrincipalId(op.owner) === permission.lease.principal.id)
        .map(op => ({ version: 1 as const, operationId: op.operationId, bridgeId: op.bridgeId, connectorId: op.connectorId,
          state: op.state, expiresAt: op.expiresAt, grantExpiresAt: op.grantExpiresAt, issuerCleanup: op.issuerCleanup }));
    },
    async status(authorization: string, id: string) {
      const op = enrollments.get(id); if (!op) throw new EnrollmentError(404, 'enrollment_not_found');
      await manage(authorization, op.bridgeId);
      return { version: 1 as const, operationId: id, bridgeId: op.bridgeId, connectorId: op.connectorId, state: op.state, expiresAt: op.expiresAt, grantExpiresAt: op.grantExpiresAt, issuerCleanup: op.issuerCleanup };
    },
    /** Owner-only: a registered enrollment's grant ends at now plus the configured days (no end when 0); expired grants may be extended. */
    async extend(authorization: string, id: string) {
      const op = enrollments.get(id); if (!op) throw new EnrollmentError(404, 'enrollment_not_found');
      await manage(authorization, op.bridgeId);
      if (op.state !== 'registered') throw new EnrollmentError(409, 'enrollment_not_registered', id);
      bridge(op, false);
      const extended = enrollments.extend(id, grantEnd(Date.now()));
      return { version: 1 as const, operationId: id, grantExpiresAt: extended.grantExpiresAt };
    },
    async revoke(authorization: string, id: string) {
      const op = enrollments.get(id); if (!op) throw new EnrollmentError(404, 'enrollment_not_found');
      await manage(authorization, op.bridgeId);
      const revoked = enrollments.revoke(id);
      for (const credentialId of [revoked.definition?.credentialId, ...revoked.retiringCredentialIds]) if (credentialId && catalog.get(credentialId)) authority.revoke(credentialId);
      return { version: 1 as const, revoked: true as const, ...await cleanup(id) };
    },
    /** Revokes every non-terminal enrollment of a bridge (used by bridge deletion); cleanup outcomes are reported per operation. */
    async revokeBridge(authorization: string, bridgeId: string) {
      const permission = await manage(authorization, bridgeId);
      const results: Array<{ operationId: string; issuerCleanup: string }> = [];
      for (const op of enrollments.recent(bridgeId)) {
        if (credentialPrincipalId(op.owner) !== permission.lease.principal.id || op.state === 'revoked') continue;
        const revoked = enrollments.revoke(op.operationId);
        for (const credentialId of [revoked.definition?.credentialId, ...revoked.retiringCredentialIds]) if (credentialId && catalog.get(credentialId)) authority.revoke(credentialId);
        results.push({ operationId: op.operationId, ...await cleanup(op.operationId) });
      }
      return results;
    },
    async abandon(authorization: string) {
      const lease = await authority.verify({ use: 'connector', token: token(authorization) });
      if (!lease) throw new EnrollmentError(401, 'connector_authentication_required');
      const op = enrollments.byCredential(lease.credentialId); if (!op) throw new EnrollmentError(403, 'connector_registration_missing');
      const revoked = enrollments.revoke(op.operationId);
      for (const credentialId of [revoked.definition?.credentialId, ...revoked.retiringCredentialIds]) if (credentialId && catalog.get(credentialId)) authority.revoke(credentialId);
      return { version: 1 as const, revoked: true as const, ...await cleanup(op.operationId) };
    },
    async renew(authorization: string) {
      const verified = proof(await authority.inspectIssuerToken('connector', token(authorization)));
      const op = enrollments.byClient(verified.iss, verified.client_id!);
      if (!op || op.state !== 'registered' || !op.definition) throw new EnrollmentError(403, 'connector_registration_inactive');
      bridge(op, false);
      const result = enrollments.rotate(op.operationId, { ...op.definition, credentialId: crypto.randomUUID(), tokenId: verified.jti,
        subject: verified.sub, expiresAt: capped(op.grantExpiresAt, verified.exp * 1000) }, verified.iat, Date.now());
      if (result.previousId) authority.revoke(result.previousId);
      return { version: 1 as const, credentialId: result.record.credentialId, expiresAt: result.record.expiresAt, connection: 'registered' as const };
    },
  };
}
export type EnrollmentService = ReturnType<typeof createEnrollmentService>;
