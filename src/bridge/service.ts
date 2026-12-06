import * as z from 'zod/v4';
import type { BindingController, BridgeCatalog } from './ports';
import type { CredentialLease, CredentialVerifier } from '../identity/credentials';
import { CreateBridgeCommandSchema, PublicationCommandSchema, type BridgeView, type OperationReceipt } from '../wire/contracts';
import { isBridgeId } from './model';
import { PublicationError, type PublicationMutation, type PublicationRepository } from './publications';

export function createPublicationService(options: {
  bridges: BridgeCatalog & { remove(id: string): Promise<void> }; operations: PublicationRepository; bindings: BindingController; credentials: CredentialVerifier;
  maxPending?: number;
}) {
  const maximum = options.maxPending ?? 8;
  if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > 32) throw new TypeError('Invalid publication concurrency');
  const release = options.operations.claim(), pending = new Map<string, Promise<void>>();
  let closed = false, unavailable = false, closing: Promise<void> | undefined;
  const guard = () => { if (closed || unavailable) throw new PublicationError(503, 'publication_unavailable'); };
  async function actor(authorization: string) {
    guard(); const lease = await options.credentials.verify({ use: 'agent', authorization }); guard();
    if (!lease) throw new PublicationError(401, 'owner_authentication_required');
    if (lease.use !== 'agent' || lease.revoked.aborted || !Number.isFinite(lease.expiresAt) || lease.expiresAt <= Date.now()
        || !lease.capabilities.includes('bridge:manage')) throw new PublicationError(403, 'bridge_management_forbidden');
    return lease;
  }
  function scope(lease: CredentialLease, id: string, creating = false) {
    if (!isBridgeId(id)) throw new PublicationError(403, 'bridge_management_forbidden');
    const current = options.bridges.get(id);
    // Existing bridges must be in the lease's live scope and owned by the principal; a new name only needs an owner-level manage lease.
    if (current ? (!lease.bridgeIds.includes(id) || current.ownerId !== lease.principal.id) : !creating) throw new PublicationError(403, 'bridge_management_forbidden');
    return current;
  }
  async function mutate(authorization: string, mutation: PublicationMutation): Promise<OperationReceipt> {
    const lease = await actor(authorization); scope(lease, mutation.command.bridgeId, mutation.kind === 'create');
    if (pending.size >= maximum) throw new PublicationError(429, 'publication_busy');
    const accepted = options.operations.accept(lease.principal.id, mutation);
    if (!accepted.fresh || mutation.kind === 'create') return accepted.receipt;
    // Intentionally synchronous after the atomic commit, before any await or response.
    const assignment = options.bindings.invalidate(accepted.receipt.bridgeId);
    const job = (async () => {
      let failed = false;
      try { if (assignment) await options.bindings.withdraw(assignment); }
      catch { failed = true; }
      options.operations.finish(accepted.receipt.operationId, failed ? 'native_cleanup_failed' : undefined);
    })();
    pending.set(accepted.receipt.operationId, job);
    void job.catch(() => { unavailable = true; }).finally(() => pending.delete(accepted.receipt.operationId));
    return accepted.receipt;
  }
  return {
    async createBridge(authorization: string, input: unknown) {
      const parsed = CreateBridgeCommandSchema.safeParse(input);
      if (!parsed.success) throw new PublicationError(400, 'invalid_bridge_command');
      return mutate(authorization, { kind: 'create', command: parsed.data });
    },
    async setPublication(authorization: string, input: unknown) {
      const parsed = PublicationCommandSchema.safeParse(input);
      if (!parsed.success) throw new PublicationError(400, 'invalid_publication_command');
      return mutate(authorization, { kind: 'publication', command: parsed.data });
    },
    /** Deletion is terminal: active access is invalidated and withdrawn, the record removed and the name tombstoned. */
    async deleteBridge(authorization: string, id: string): Promise<{ deleted: true; bridgeId: string }> {
      const lease = await actor(authorization), current = scope(lease, id);
      if (!current) throw new PublicationError(404, 'bridge_not_found');
      if (pending.size >= maximum) throw new PublicationError(429, 'publication_busy');
      const assignment = options.bindings.invalidate(id);
      try { if (assignment) await options.bindings.withdraw(assignment); }
      catch { throw new PublicationError(503, 'native_cleanup_failed'); }
      await options.bridges.remove(id);
      return { deleted: true, bridgeId: id };
    },
    async getBridge(authorization: string, id: string): Promise<BridgeView> {
      const lease = await actor(authorization), current = scope(lease, id);
      if (!current) throw new PublicationError(404, 'bridge_not_found');
      const binding = options.bindings.get(id);
      const ready = binding && !binding.invalidated.aborted && binding.binding.bridgeRevision === current.revision && binding.binding.connectorId === current.connectorId;
      return { version: 1, bridgeId: id, revision: current.revision, desiredState: current.desiredState,
        connection: current.desiredState === 'unpublished' ? 'disconnected' : ready ? 'ready' : 'waiting' };
    },
    async getOperation(authorization: string, id: string): Promise<OperationReceipt> {
      if (!z.uuid().safeParse(id).success) throw new PublicationError(400, 'invalid_operation_id');
      const lease = await actor(authorization), operation = options.operations.get(id);
      if (!operation || operation.ownerId !== lease.principal.id) throw new PublicationError(404, 'operation_not_found');
      scope(lease, operation.receipt.bridgeId);
      return operation.receipt;
    },
    async getRequestOperation(authorization: string, id: string): Promise<OperationReceipt> {
      if (!z.uuid().safeParse(id).success) throw new PublicationError(400, 'invalid_request_id');
      const lease = await actor(authorization), operation = options.operations.byRequest(lease.principal.id, id);
      if (!operation) throw new PublicationError(404, 'operation_not_found');
      scope(lease, operation.receipt.bridgeId);
      return operation.receipt;
    },
    close(): Promise<void> {
      if (!closing) {
        closed = true;
        closing = (async () => {
          try {
            await Promise.allSettled([...pending.values()]);
            if (unavailable) throw new Error('Publication outcome persistence failed');
          } finally { release(); }
        })();
      }
      return closing;
    },
  };
}
export type PublicationService = ReturnType<typeof createPublicationService>;
