import * as z from 'zod/v4';

export const HostedClientProfileSchema = z.object({ id: z.string().regex(/^[a-z][a-z0-9-]{0,31}$/), name: z.string().min(1).max(100),
  redirectUris: z.array(z.string().url().max(2048)).min(1).max(4), applicationType: z.enum(['web', 'native']).default('web') }).strict();
export type HostedClientProfile = z.input<typeof HostedClientProfileSchema>;
export interface HostedClientInfo { readonly profileId: string; readonly name: string; readonly clientId: string; readonly redirectUris: readonly string[] }
export interface HostedConsent { readonly query: string; readonly clientName: string; readonly redirectUri: string; readonly resource: string; readonly scopes: readonly string[] }
export const HOSTED_SCOPES = ['bridge:access', 'offline_access'] as const;

/** The provider uses both direct signed parameters and a single opaque continuation parameter. */
export function hostedAuthorizationQuery(params: URLSearchParams): string | null {
  if (!params.has('oauth_query')) return params.toString();
  if (params.size !== 1) return null;
  const query = params.get('oauth_query')!;
  return query.length <= 16384 && !new URLSearchParams(query).has('oauth_query') ? query : null;
}
export const HOSTED_CLIENT_PROFILES: readonly HostedClientProfile[] = [
  { id: 'claude', name: 'Claude', redirectUris: ['https://claude.ai/api/mcp/auth_callback'] },
  { id: 'openai', name: 'OpenAI hosted MCP', redirectUris: ['https://chatgpt.com/connector_platform_oauth_redirect'] },
];
