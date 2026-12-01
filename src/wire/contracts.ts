import * as z from 'zod/v4';
import { isBridgeId } from '../bridge/model';
import { isCredentialIssuer } from '../identity/records';

export const WIRE_VERSION = 1;
const bridgeId = z.string().refine(isBridgeId);
const revision = z.number().int().positive();
const desiredState = z.enum(['published', 'unpublished']);

/** Actor identity and destination URLs are deliberately absent from management input. */
export const CreateBridgeCommandSchema = z.object({
  version: z.literal(WIRE_VERSION), requestId: z.uuid(), bridgeId,
}).strict();

export const PublicationCommandSchema = z.object({
  version: z.literal(WIRE_VERSION), requestId: z.uuid(), bridgeId, expectedRevision: revision, desiredState,
}).strict();

export const BridgeViewSchema = z.object({
  version: z.literal(WIRE_VERSION), bridgeId, revision, desiredState,
  connection: z.enum(['waiting', 'ready', 'disconnected', 'failed']),
}).strict();

const receipt = { version: z.literal(WIRE_VERSION), operationId: z.uuid(), bridgeId, revision };
export const OperationReceiptSchema = z.discriminatedUnion('phase', [
  z.object({ ...receipt, phase: z.literal('accepted') }).strict(),
  z.object({ ...receipt, phase: z.literal('applied') }).strict(),
  z.object({ ...receipt, phase: z.literal('failed'), error: z.string().min(1) }).strict(),
]);

/** Sensitive HTTPS exchange: token is one-use; never persist or log this DTO. */
export const EnrollmentRequestSchema = z.object({
  version: z.literal(WIRE_VERSION), token: z.string().min(1).max(4096),
}).strict();

export const ConnectorCredentialSchema = z.object({
  version: z.literal(1), credentialId: z.string().min(1).max(256),
  accessToken: z.string().min(1).max(16384), expiresAt: z.number().int().positive(),
  issuer: z.string().max(2048).refine(isCredentialIssuer), resource: z.string().min(1).max(2048),
  clientId: z.string().min(1).max(512), clientSecret: z.string().min(1).max(4096),
}).strict().refine(value => Buffer.byteLength(JSON.stringify(value), 'utf8') <= 32768, 'Credential bundle too large');
export const EnrollmentResultSchema = z.object({
  version: z.literal(WIRE_VERSION), bridgeId, connectorId: z.string().min(1).max(128),
  credential: z.string().min(1).max(32768), expiresAt: z.number().int().positive(), connection: z.literal('registered'),
}).strict();

/** Issued by the host after connector authentication, not proof of readiness by itself. */
export const BindingAssignmentSchema = z.object({
  version: z.literal(WIRE_VERSION), bridgeId, connectorId: z.string().min(1).max(128),
  bridgeRevision: revision, generation: revision, forwardPort: z.number().int().min(1).max(65535),
}).strict();

export type CreateBridgeCommand = z.infer<typeof CreateBridgeCommandSchema>;
export type PublicationCommand = z.infer<typeof PublicationCommandSchema>;
export type BridgeView = z.infer<typeof BridgeViewSchema>;
export type OperationReceipt = z.infer<typeof OperationReceiptSchema>;
export type EnrollmentRequest = z.infer<typeof EnrollmentRequestSchema>;
export type EnrollmentResult = z.infer<typeof EnrollmentResultSchema>;
export type ConnectorCredential = z.infer<typeof ConnectorCredentialSchema>;
export type BindingAssignmentMessage = z.infer<typeof BindingAssignmentSchema>;

/** Never include decrypted credentials in JSON/schema exception messages. */
export function parseConnectorCredential(text: string): ConnectorCredential {
  try { return ConnectorCredentialSchema.parse(JSON.parse(text)); }
  catch { throw new Error('Invalid connector credential bundle'); }
}
