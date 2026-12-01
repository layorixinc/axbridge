import * as client from 'openid-client';
import * as z from 'zod/v4';
import type { SecretStore } from '../secrets/store';
import { isCredentialIssuer } from '../identity/records';
import { IssuerClientSchema, type IssuerClient } from './enrollment-records';

export interface ProvisionedConnector extends IssuerClient {
  readonly resource: string; readonly clientSecret: string; readonly accessToken: string;
}
export interface ConnectorIssuer {
  readonly issuer: string; readonly resource: string;
  provision(operationId: string, onRegistered: (value: IssuerClient) => void): Promise<ProvisionedConnector>;
  remove(value: IssuerClient): Promise<void>;
}
export class IssuerProvisionError extends Error {
  constructor(readonly outcome: 'rejected' | 'indeterminate') { super('Connector issuer provisioning failed'); }
}

/** The reviewed profile uses one origin for discovery, registration, token and management. */
export function protectedIssuerFetch(issuer: string, allowLoopbackHttp = false): client.CustomFetch {
  if (!isCredentialIssuer(issuer) || (new URL(issuer).protocol !== 'https:' && !allowLoopbackHttp)) throw new TypeError('Issuer requires HTTPS');
  const origin = new URL(issuer).origin;
  return async (input, options) => {
    const url = new URL(input);
    if (url.origin !== origin || url.username || url.password || url.hash || url.search) throw new Error('Unapproved issuer destination');
    const deadline = AbortSignal.timeout(5000);
    const body = options.body instanceof Uint8Array
      ? options.body.buffer instanceof ArrayBuffer
        ? new Uint8Array(options.body.buffer, options.body.byteOffset, options.body.byteLength)
        : new Uint8Array(options.body)
      : options.body;
    const response = await fetch(input, { ...options, body, redirect: 'error', signal: options.signal ? AbortSignal.any([options.signal, deadline]) : deadline });
    if (!response.body) return new Response(null, { status: response.status, headers: response.headers });
    const reader = response.body.getReader(), bytes = new Uint8Array(65536); let offset = 0;
    try {
      while (true) { const next = await reader.read(); if (next.done) break;
        if (offset + next.value.length > bytes.length) throw new Error('Issuer response too large');
        bytes.set(next.value, offset); offset += next.value.length;
      }
      const headers = new Headers(response.headers); headers.delete('content-length'); headers.delete('content-encoding');
      return new Response(bytes.subarray(0, offset), { status: response.status, headers });
    } finally { await reader.cancel(); }
  };
}
const metadataSchema = z.object({ client_id: z.string().min(1).max(512), client_secret: z.string().min(1).max(4096),
  registration_access_token: z.string().min(1).max(16384), registration_client_uri: z.string().max(2048).refine(isCredentialIssuer) });
export async function createOidcConnectorIssuer(options: {
  issuer: string; resource: string; initialAccessTokenRef: string; vault: SecretStore; allowLoopbackHttp?: boolean;
}): Promise<ConnectorIssuer> {
  const transport = protectedIssuerFetch(options.issuer, options.allowLoopbackHttp);
  const requestOptions = { [client.customFetch]: transport, execute: options.allowLoopbackHttp ? [client.allowInsecureRequests] : undefined, timeout: 5 };
  const bootstrap = await client.discovery(new URL(options.issuer), 'axbridge-registration-manager', undefined, undefined, requestOptions);
  const metadata = bootstrap.serverMetadata();
  if (!metadata.registration_endpoint || !metadata.token_endpoint || metadata.issuer !== options.issuer) throw new Error('Issuer registration profile unavailable');
  for (const value of [metadata.registration_endpoint, metadata.token_endpoint]) if (new URL(value).origin !== new URL(options.issuer).origin) throw new Error('Cross-origin issuer profile unsupported');
  return {
    issuer: options.issuer, resource: options.resource,
    async provision(operationId, onRegistered) {
      let registered = false;
      try {
        const initialAccessToken = await options.vault.get(options.initialAccessTokenRef);
        if (!initialAccessToken) throw new Error('Issuer registration credential unavailable');
        const configuration = await client.dynamicClientRegistration(new URL(options.issuer), {
          client_name: `axbridge-${operationId}`, grant_types: ['client_credentials'], response_types: [], redirect_uris: [],
          token_endpoint_auth_method: 'client_secret_post', scope: 'connector:connect',
        }, undefined, { ...requestOptions, initialAccessToken });
        registered = true;
        configuration[client.customFetch] = transport;
        if (options.allowLoopbackHttp) client.allowInsecureRequests(configuration);
        const record = metadataSchema.parse(configuration.clientMetadata());
        if (new URL(record.registration_client_uri).origin !== new URL(options.issuer).origin) throw new Error('Unapproved client management URI');
        const managementRef = `enrollment-management:${operationId}`;
        await options.vault.set(managementRef, record.registration_access_token);
        const value = IssuerClientSchema.parse({ issuer: options.issuer, clientId: record.client_id, managementUri: record.registration_client_uri, managementRef });
        onRegistered(value);
        const tokens = await client.clientCredentialsGrant(configuration, { resource: options.resource, scope: 'connector:connect' });
        return { ...value, resource: options.resource, clientSecret: record.client_secret, accessToken: tokens.access_token };
      } catch (error) {
        // No retry of registration POST: even timeout/invalid response may follow an upstream side effect.
        throw new IssuerProvisionError(!registered && error instanceof client.ResponseBodyError ? 'rejected' : 'indeterminate');
      }
    },
    async remove(input) {
      const value = IssuerClientSchema.parse(input);
      if (value.issuer !== options.issuer || new URL(value.managementUri).origin !== new URL(options.issuer).origin) throw new Error('Unapproved client management destination');
      const token = await options.vault.get(value.managementRef); if (!token) throw new Error('Client management credential unavailable');
      const response = await client.fetchProtectedResource(bootstrap, token, new URL(value.managementUri), 'DELETE');
      await response.body?.cancel();
      if (response.status !== 204 && response.status !== 404) throw new Error('Issuer client cleanup failed');
    },
  };
}
