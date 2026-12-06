import * as z from 'zod/v4';
import { isBridgeId } from '../bridge/model';

/** Identifiers are exact: never normalize an issuer into another principal. */
export function isCredentialIssuer(value: string): boolean {
  try {
    const url = new URL(value);
    return !url.username && !url.password && !url.hash && !url.search
      && (url.protocol === 'https:' || (url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname)));
  } catch { return false; }
}
const identifier = z.string().min(1).max(256);
const issuer = z.string().max(2048).refine(isCredentialIssuer);
const subject = z.string().min(1).max(512);
const ownerSchema = z.object({ issuer, subject }).strict();
const capability = z.enum(['bridge:access', 'bridge:manage', 'connector:connect']);
const definitionShape = {
  credentialId: identifier, issuer, subject, tokenId: identifier, owner: ownerSchema,
  use: z.enum(['agent', 'connector']), audience: z.string().min(1).max(2048),
  capabilities: z.array(capability).min(1).max(3),
  /** Explicit bridge IDs, or the single marker '*' meaning "every bridge the owner principal currently owns" (resolved at verification). */
  bridgeIds: z.array(z.string().refine(value => value === '*' || isBridgeId(value))).min(1).max(128),
  expiresAt: z.number().int().positive(),
};
function validPolicy(value: { use: 'agent' | 'connector'; capabilities: string[]; bridgeIds: string[] }) {
  return new Set(value.capabilities).size === value.capabilities.length && new Set(value.bridgeIds).size === value.bridgeIds.length
    && (!value.bridgeIds.includes('*') || (value.bridgeIds.length === 1 && value.use === 'agent'))
    && value.capabilities.every(capability => value.use === 'connector' ? capability === 'connector:connect' : capability !== 'connector:connect');
}
export const CredentialDefinitionSchema = z.object(definitionShape).strict().refine(validPolicy, 'Invalid credential purpose/scope');
export const CredentialRecordSchema = z.object({ ...definitionShape, revokedAt: z.number().int().positive().nullable() }).strict().refine(validPolicy, 'Invalid credential purpose/scope');
export type CredentialDefinition = z.infer<typeof CredentialDefinitionSchema>;
export type CredentialRecord = z.infer<typeof CredentialRecordSchema>;

/** Host-owned mapping, not an actor label or a model-supplied claim. */
export function credentialPrincipalId(owner: CredentialDefinition['owner']): string {
  const validated = ownerSchema.parse(owner);
  return JSON.stringify([validated.issuer, validated.subject]);
}

export interface CredentialCatalog {
  /** Trusted host operation only. Identity/policy is create-only; revoked IDs/tokens cannot be reused. */
  register(definition: CredentialDefinition): CredentialRecord;
  get(credentialId: string): CredentialRecord | null;
  lookup(issuer: string, subject: string, tokenId: string): CredentialRecord | null;
  /** Sticky and idempotent; the record is durable before this returns. */
  revoke(credentialId: string): CredentialRecord | null;
  close(): void;
}
