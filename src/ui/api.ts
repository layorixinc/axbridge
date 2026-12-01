import type { BridgeView, CreateBridgeCommand, OperationReceipt, PublicationCommand } from '../wire/contracts';

/** Browser-side port; implementation must use the authenticated, CSRF-protected facade.
 * No Bun, native process, secret-store or application database capability enters this API.
 */
export interface ManagementApi {
  createBridge(command: CreateBridgeCommand, signal: AbortSignal): Promise<OperationReceipt>;
  getBridge(id: string, signal: AbortSignal): Promise<BridgeView>;
  setPublication(command: PublicationCommand, signal: AbortSignal): Promise<OperationReceipt>;
  getOperation(id: string, signal: AbortSignal): Promise<OperationReceipt>;
}
