import type { CreateBridgeCommand, OperationReceipt, PublicationCommand } from '../wire/contracts';

export type PublicationMutation =
  | { readonly kind: 'create'; readonly command: CreateBridgeCommand }
  | { readonly kind: 'publication'; readonly command: PublicationCommand };
export interface PublicationOperation {
  readonly ownerId: string;
  readonly requestId: string;
  readonly receipt: OperationReceipt;
}
export interface PublicationRepository {
  /** One worker per database. Recover interrupted accepted commands as failed; never replay writes. */
  claim(): () => void;
  /** Synchronous atomic command+policy commit. No await between this return and binding invalidation. */
  accept(ownerId: string, input: PublicationMutation): { readonly fresh: boolean; readonly receipt: OperationReceipt };
  get(operationId: string): PublicationOperation | null;
  byRequest(ownerId: string, requestId: string): PublicationOperation | null;
  finish(operationId: string, error?: 'interrupted' | 'native_cleanup_failed'): OperationReceipt;
}
export class PublicationError extends Error {
  constructor(readonly status: number, readonly code: string) { super(code); this.name = 'PublicationError'; }
}
