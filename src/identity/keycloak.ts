import * as z from 'zod/v4';

const audience = z.string().url().max(2048).refine(value => {
  try {
    const url = new URL(value); return url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash;
  } catch { return false; }
});
const optionsSchema = z.object({
  realm: z.string().regex(/^[a-z][a-z0-9-]{0,63}$/), ownerClientId: z.string().regex(/^[a-z][a-z0-9-]{0,63}$/),
  ownerClientSecret: z.string().min(32).max(4096), ownerAudience: audience, connectorAudience: audience,
  connectorTtlSeconds: z.number().int().min(15).max(300).default(120),
}).strict();

/** Contains a bootstrap secret: write only to a private import file, never stdout or a public API.
 * Imports no admin account. The operator must provision a bounded initial registration token separately.
 */
export function createKeycloakRealm(input: z.input<typeof optionsSchema>) {
  const result = optionsSchema.safeParse(input);
  if (!result.success || result.data.ownerAudience === result.data.connectorAudience) throw new TypeError('Invalid Keycloak realm profile');
  const options = result.data;
  const clientIdMapper = { name: 'Authenticated service client', protocol: 'openid-connect', protocolMapper: 'oidc-usersessionmodel-note-mapper',
    config: { 'user.session.note': 'clientId', 'claim.name': 'client_id', 'jsonType.label': 'String', 'access.token.claim': 'true', 'id.token.claim': 'false' } };
  const scope = (name: string, resource?: string) => ({ name, protocol: 'openid-connect',
    attributes: { 'include.in.token.scope': 'true', 'display.on.consent.screen': 'false' },
    protocolMappers: resource ? [clientIdMapper, { name: 'Exact resource audience', protocol: 'openid-connect', protocolMapper: 'oidc-audience-mapper',
      config: { 'included.custom.audience': resource, 'access.token.claim': 'true', 'id.token.claim': 'false' } }] : [],
  });
  return {
    realm: options.realm, enabled: true, sslRequired: 'all', registrationAllowed: false, resetPasswordAllowed: false,
    accessTokenLifespan: options.connectorTtlSeconds, defaultSignatureAlgorithm: 'RS256',
    defaultDefaultClientScopes: ['connector:connect'], defaultOptionalClientScopes: [],
    clientScopes: [scope('connector:connect', options.connectorAudience), scope('bridge:manage', options.ownerAudience), scope('bridge:access')],
    clients: [{ clientId: options.ownerClientId, secret: options.ownerClientSecret, protocol: 'openid-connect', publicClient: false,
      serviceAccountsEnabled: true, standardFlowEnabled: false, implicitFlowEnabled: false, directAccessGrantsEnabled: false,
      fullScopeAllowed: false, defaultClientScopes: ['bridge:manage', 'bridge:access'], optionalClientScopes: [],
      attributes: { 'access.token.lifespan': '600', 'access.token.header.type.rfc9068': 'false' } }],
  };
}
