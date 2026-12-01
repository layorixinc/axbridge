import * as z from 'zod/v4';
import { ConnectorConfigSchema } from '../config/connector';
import { ConnectorCredentialSchema } from '../wire/contracts';
import type { Vault } from '../secrets/vault';
import type { ConnectorStore } from './contracts';

const recordSchema = z.object({ configuration: ConnectorConfigSchema, credential: ConnectorCredentialSchema }).strict();
export function createConnectorStore(vault: Vault, credentialRef: string): ConnectorStore {
  if (!credentialRef || credentialRef.length > 256 || credentialRef.includes('\0')) throw new TypeError('Invalid connector vault reference');
  let closed = false;
  const guard = () => { if (closed) throw new Error('Connector store is closed'); };
  async function read() {
    guard(); const text = await vault.get(credentialRef); if (text === null) return null;
    let record: z.infer<typeof recordSchema>;
    try { record = recordSchema.parse(JSON.parse(text)); } catch { throw new Error('Invalid encrypted connector record'); }
    if (record.configuration.credentialRef !== credentialRef) throw new Error('Connector vault reference mismatch');
    return { text, record };
  }
  return {
    credentialRef,
    async read() { return (await read())?.record.configuration ?? null; },
    async readCredential() { return (await read())?.record.credential ?? null; },
    async saveEnrollment(configuration, credential) {
      guard(); const record = recordSchema.parse({ configuration, credential });
      if (record.configuration.credentialRef !== credentialRef) throw new Error('Connector vault reference mismatch');
      if (!await vault.compareAndSet(credentialRef, null, JSON.stringify(record))) throw new Error('Connector is already enrolled');
    },
    async replaceCredential(expectedId, credential) {
      const current = await read(); if (!current || current.record.credential.credentialId !== expectedId) throw new Error('Connector credential update conflict');
      const next = ConnectorCredentialSchema.parse(credential), previous = current.record.credential;
      if (next.issuer !== previous.issuer || next.clientId !== previous.clientId || next.clientSecret !== previous.clientSecret || next.resource !== previous.resource)
        throw new Error('Connector client identity cannot change during token renewal');
      if (!await vault.compareAndSet(credentialRef, current.text, JSON.stringify({ configuration: current.record.configuration, credential: next })))
        throw new Error('Connector credential update conflict');
    },
    async close() { closed = true; },
  };
}
