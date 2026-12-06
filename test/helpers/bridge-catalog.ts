import type { BridgeRegistration } from '../../src/bridge/model';

/** Minimal catalog for identity/policy tests: owner-less lookups by name with per-owner listing. */
export function memoryCatalog(ownerId: string, ids: readonly string[]) {
  const records = new Map(ids.map((id, index) => [id, { id, ownerId, connectorId: 'connector-' + index, desiredState: 'published' as const, revision: 1 } satisfies BridgeRegistration]));
  return {
    get: (id: string) => records.get(id) ?? null,
    list: (owner: string) => [...records.values()].filter(record => record.ownerId === owner),
    add(id: string) { records.set(id, { id, ownerId, connectorId: 'connector-' + records.size, desiredState: 'published', revision: 1 }); },
    remove(id: string) { records.delete(id); },
  };
}
