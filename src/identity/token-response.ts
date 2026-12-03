import * as z from 'zod/v4';

type GrantErrorCode = 'identity_token_rate_limited' | 'identity_token_denied' | 'identity_token_unavailable'
  | 'identity_token_invalid_response' | 'owner_grant_revoked' | 'owner_grant_policy_changed';

export class IdentityGrantError extends Error {
  readonly status: 403 | 429 | 503;
  constructor(readonly code: GrantErrorCode, readonly retryAfterSeconds?: number) {
    super('Identity grant request rejected'); this.name = 'IdentityGrantError';
    this.status = code === 'identity_token_rate_limited' ? 429
      : code === 'identity_token_denied' || code === 'owner_grant_revoked' || code === 'owner_grant_policy_changed' ? 403 : 503;
  }
}

const token = z.object({ access_token: z.string().min(1).max(16384), token_type: z.literal('Bearer') });

/** Preserve safe admission metadata, never provider bodies or raw parsing exceptions. */
export async function readIdentityToken(response: Response): Promise<string> {
  if (!response.ok) {
    const raw = response.headers.get('retry-after') ?? response.headers.get('x-retry-after');
    const seconds = raw && /^\d{1,4}$/.test(raw) ? Number(raw) : 0;
    const retry = seconds > 0 && seconds <= 3600 ? seconds : undefined;
    const error = new IdentityGrantError(response.status === 429 ? 'identity_token_rate_limited'
      : response.status === 401 || response.status === 403 ? 'identity_token_denied' : 'identity_token_unavailable',
    response.status === 429 ? retry : undefined);
    try { await response.body?.cancel(); } finally { throw error; }
  }
  try {
    const result = token.safeParse(await response.json());
    if (result.success) return result.data.access_token;
  } catch { /* Do not reflect untrusted payloads or parser errors. */ }
  throw new IdentityGrantError('identity_token_invalid_response');
}
