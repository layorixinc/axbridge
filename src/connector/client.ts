import * as client from 'openid-client';
import * as z from 'zod/v4';
import { ConnectorConfigSchema, type ConnectorConfig } from '../config/connector';
import { isLocalEndpoint, isPublicOrigin } from '../config/endpoints';
import type { ConnectorStore } from '../storage/contracts';
import { ConnectorCredentialSchema, EnrollmentRequestSchema, EnrollmentResultSchema, parseConnectorCredential, type ConnectorCredential } from '../wire/contracts';
import type { EnrollmentClient } from './enrollment';
import { protectedIssuerFetch } from './issuer';
import { ConnectorFailure, checkConnectorResponse, connectorJson, fetchConnector } from './failure';

export class ConnectorEnrollmentError extends Error {
  constructor(readonly remoteCleanup: 'revoked' | 'unknown') { super('Connector storage failed; inspect enrollment cleanup outcome'); this.name = 'ConnectorEnrollmentError'; }
}
function origin(value: string, allowHttp: boolean) {
  if (!isPublicOrigin(value) || (new URL(value).protocol !== 'https:' && !allowHttp)) throw new TypeError('Connector host requires HTTPS');
  return value;
}
async function post(host: string, path: string, authorization: string, signal: AbortSignal) {
  const response = await fetch(host + path, { method: 'POST', redirect: 'error', headers: { authorization, 'content-type': 'application/json' },
    body: JSON.stringify({ version: 1 }), signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]) });
  if (!response.ok) { await response.body?.cancel(); throw new Error(`Connector enrollment HTTP ${response.status}`); }
  const reader = response.body?.getReader(); if (!reader) throw new Error('Missing enrollment response');
  const bytes = new Uint8Array(65536); let offset = 0;
  try {
    while (true) { const next = await reader.read(); if (next.done) break;
      if (offset + next.value.length > bytes.length) throw new Error('Enrollment response too large');
      bytes.set(next.value, offset); offset += next.value.length;
    }
    try { return JSON.parse(new TextDecoder().decode(bytes.subarray(0, offset))) as unknown; }
    catch { throw new Error('Invalid enrollment response'); }
  } finally { await reader.cancel(); }
}
export function createEnrollmentClient(options: { allowLoopbackHttp?: boolean } = {}): EnrollmentClient {
  return {
    async redeem(hostOrigin, input, signal) {
      const request = EnrollmentRequestSchema.parse(input), host = origin(hostOrigin, options.allowLoopbackHttp === true);
      if (!/^axenr1_[A-Za-z0-9_-]{43}$/.test(request.token)) throw new TypeError('Invalid enrollment capability');
      return EnrollmentResultSchema.parse(await post(host, '/enrollments/redeem', `Enrollment ${request.token}`, signal));
    },
  };
}
export async function enrollConnector(options: {
  hostOrigin: string; enrollmentToken: string; approvedEndpoint: string; store: ConnectorStore; signal: AbortSignal; allowLoopbackHttp?: boolean;
}): Promise<ConnectorConfig> {
  if (typeof options.approvedEndpoint !== 'string' || options.approvedEndpoint.length > 4096 || !isLocalEndpoint(options.approvedEndpoint)) throw new TypeError('An explicitly approved loopback endpoint is required');
  const host = origin(options.hostOrigin, options.allowLoopbackHttp === true);
  if (!/^axenr1_[A-Za-z0-9_-]{43}$/.test(options.enrollmentToken)) throw new TypeError('Invalid enrollment capability');
  if (await options.store.read()) throw new Error('Connector is already enrolled');
  const result = await createEnrollmentClient({ allowLoopbackHttp: options.allowLoopbackHttp })
    .redeem(host, { version: 1, token: options.enrollmentToken }, options.signal);
  let credential: ConnectorCredential;
  try { credential = parseConnectorCredential(result.credential); }
  catch { throw new ConnectorEnrollmentError('unknown'); }
  try {
    protectedIssuerFetch(credential.issuer, options.allowLoopbackHttp);
    if (credential.expiresAt !== result.expiresAt) throw new Error('Invalid enrollment credential expiry');
    const configuration = ConnectorConfigSchema.parse({ role: 'connector', hostOrigin: host, bridgeId: result.bridgeId, connectorId: result.connectorId,
      localEndpoint: options.approvedEndpoint, credentialRef: options.store.credentialRef });
    await options.store.saveEnrollment(configuration, credential); return configuration;
  } catch {
    let remoteCleanup: 'revoked' | 'unknown' = 'unknown';
    try {
      const abandoned = z.object({ revoked: z.literal(true) }).parse(await post(host, '/connectors/abandon', `Bearer ${credential.accessToken}`, options.signal));
      if (abandoned.revoked) remoteCleanup = 'revoked';
    } catch { /* No replay: expose an unknown outcome so the owner can inspect/revoke the operation. */ }
    throw new ConnectorEnrollmentError(remoteCleanup);
  }
}

export async function renewConnector(options: { store: ConnectorStore; signal: AbortSignal; allowLoopbackHttp?: boolean }) {
  const configuration = await options.store.read(), old = await options.store.readCredential();
  if (!configuration || !old) throw new Error('Connector is not enrolled');
  const protectedTransport = protectedIssuerFetch(old.issuer, options.allowLoopbackHttp);
  const transport: client.CustomFetch = async (input, init) => {
    let response: Response;
    try { response = await protectedTransport(input, { ...init, signal: init.signal ? AbortSignal.any([init.signal, options.signal]) : options.signal }); }
    catch (error) {
      if (options.signal.aborted) throw new ConnectorFailure('stopped', 'renew');
      if (error instanceof TypeError || (error instanceof Error && ['AbortError', 'TimeoutError'].includes(error.name)))
        throw new ConnectorFailure('control_unavailable', 'renew');
      throw new ConnectorFailure('invalid_control_response', 'renew');
    }
    return checkConnectorResponse(response, 'renew');
  };
  const provider = await client.discovery(new URL(old.issuer), old.clientId, old.clientSecret, undefined,
    { [client.customFetch]: transport, execute: options.allowLoopbackHttp ? [client.allowInsecureRequests] : undefined, timeout: 5 });
  const token = await client.clientCredentialsGrant(provider, { resource: old.resource, scope: 'connector:connect' });
  const receipt = z.object({ version: z.literal(1), credentialId: z.string().min(1).max(256), expiresAt: z.number().int().positive(), connection: z.literal('registered') }).strict()
    .parse(await connectorJson(await fetchConnector(origin(configuration.hostOrigin, options.allowLoopbackHttp === true) + '/connectors/renew', {
      method: 'POST', headers: { authorization: `Bearer ${token.access_token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ version: 1 }), redirect: 'error', signal: AbortSignal.any([options.signal, AbortSignal.timeout(10_000)]),
    }, 'renew', options.signal), 'renew'));
  const renewed = ConnectorCredentialSchema.parse({ ...old, accessToken: token.access_token, credentialId: receipt.credentialId, expiresAt: receipt.expiresAt });
  try { await options.store.replaceCredential(old.credentialId, renewed); }
  catch { throw new ConnectorFailure('operation_failed', 'storage'); }
  return { ...configuration, accessToken: renewed.accessToken, credentialId: renewed.credentialId, expiresAt: renewed.expiresAt };
}
