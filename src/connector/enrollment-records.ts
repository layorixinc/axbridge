import { createHash } from 'node:crypto';
import * as z from 'zod/v4';
import { isBridgeId } from '../bridge/model';
import { CredentialDefinitionSchema, isCredentialIssuer, type CredentialDefinition, type CredentialRecord } from '../identity/records';

export class EnrollmentError extends Error {
  constructor(readonly status: number, readonly code: string, readonly operationId?: string) { super(code); this.name = 'EnrollmentError'; }
}
export const IssuerClientSchema = z.object({ issuer: z.string().refine(isCredentialIssuer), clientId: z.string().min(1).max(512),
  managementUri: z.string().max(2048).refine(isCredentialIssuer), managementRef: z.string().min(1).max(256) }).strict();
export type IssuerClient = z.infer<typeof IssuerClientSchema>;
const seedShape = {
  operationId: z.uuid(), tokenHash: z.string().regex(/^[a-f0-9]{64}$/), bridgeId: z.string().refine(isBridgeId),
  connectorId: z.string().min(1).max(128), bridgeRevision: z.number().int().positive(),
  owner: z.object({ issuer: z.string().refine(isCredentialIssuer), subject: z.string().min(1).max(512) }).strict(),
  creatorCredentialId: z.string().min(1).max(256), creatorExpiresAt: z.number().int().positive(),
  expiresAt: z.number().int().positive(),
  /** End of the delegated connector grant; null means no end (until revoked). */
  grantExpiresAt: z.number().int().positive().nullable(), credentialId: z.string().min(1).max(256),
  bundleRef: z.string().min(1).max(256),
};
export const EnrollmentSeedSchema = z.object(seedShape).strict();
export const EnrollmentOperationSchema = z.object({ ...seedShape,
  state: z.enum(['provisioning', 'issued', 'registered', 'failed', 'indeterminate', 'revoked']),
  client: IssuerClientSchema.nullable(), definition: CredentialDefinitionSchema.nullable(), tokenIat: z.number().int().nonnegative(),
  /** Predecessor credentials still serving overlapped renewals (newest last). Revoked once past expiry plus drain grace, or by enrollment revocation. */
  retiringCredentialIds: z.array(z.string().min(1).max(256)).max(4).default([]),
  issuerCleanup: z.enum(['unknown', 'deleted']),
}).strict();
export type EnrollmentSeed = z.infer<typeof EnrollmentSeedSchema>;
export type EnrollmentOperation = z.infer<typeof EnrollmentOperationSchema>;
export function enrollmentHash(token: string): string {
  if (!/^axenr1_[A-Za-z0-9_-]{43}$/.test(token)) throw new EnrollmentError(401, 'invalid_enrollment_token');
  return createHash('sha256').update(token).digest('hex');
}
export interface EnrollmentRepository {
  begin(seed: EnrollmentSeed, now: number): EnrollmentOperation;
  get(operationId: string): EnrollmentOperation | null;
  /** Latest 100 durable operations for a bridge; caller must enforce owner policy. */
  recent(bridgeId: string): EnrollmentOperation[];
  byToken(token: string): EnrollmentOperation | null;
  byClient(issuer: string, clientId: string): EnrollmentOperation | null;
  byCredential(credentialId: string): EnrollmentOperation | null;
  attachClient(operationId: string, client: IssuerClient): void;
  issued(operationId: string, definition: CredentialDefinition, tokenIat: number): void;
  fail(operationId: string, state: 'failed' | 'indeterminate'): void;
  /** Consumes the token and inserts its credential in one immediate transaction. */
  redeem(token: string, now: number): CredentialRecord;
  /** Registers the successor and revokes only the retiring predecessor from the previous rotation; previousId names that revoked credential. */
  rotate(operationId: string, definition: CredentialDefinition, tokenIat: number, now: number): { record: CredentialRecord; previousId: string | null };
  /** Sets a registered enrollment's grant end (null: no end); refuses any other state. */
  extend(operationId: string, grantExpiresAt: number | null): EnrollmentOperation;
  revoke(operationId: string): EnrollmentOperation;
  cleaned(operationId: string): void;
}
