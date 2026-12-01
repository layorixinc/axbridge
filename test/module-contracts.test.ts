import { expect, test } from 'bun:test';
import { HostConfigSchema } from '../src/config/host';
import { ConnectorConfigSchema } from '../src/config/connector';
import { BindingAssignmentSchema, BridgeViewSchema, EnrollmentResultSchema, OperationReceiptSchema, PublicationCommandSchema } from '../src/wire/contracts';

const host = {
  role: 'host', publicOrigin: 'https://axbridge.axsdk.ai', listen: { hostname: '127.0.0.1', port: 18080 },
  stateDirectory: './state', limits: { maxConcurrent: 8, maxBodyBytes: 4096, maxDurationMs: 5000 },
};
const connector = {
  role: 'connector', hostOrigin: 'https://axbridge.axsdk.ai', bridgeId: 'alpha', connectorId: 'connector',
  localEndpoint: 'http://localhost:5555/mcp', credentialRef: 'connector-credential',
};

test('a publication command cannot supply identity, a destination or an unsupported wire version', () => {
  const command = { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', expectedRevision: 1, desiredState: 'published' };
  for (const input of [
    { ...command, ownerId: 'victim' },
    { ...command, upstream: 'http://169.254.169.254/' },
    { ...command, version: 2 },
    { ...command, bridgeId: '../admin' },
  ]) expect(PublicationCommandSchema.safeParse(input).success).toBe(false);
});

test('connector persistence rejects non-local destinations, URL credentials and plaintext tokens', () => {
  for (const input of [
    { ...connector, localEndpoint: 'http://192.168.1.5:5555/mcp' },
    { ...connector, localEndpoint: 'http://user:secret@127.0.0.1:5555/mcp' },
    { ...connector, localEndpoint: 'http://127.0.0.1:5555/mcp?url=http://private/' },
    { ...connector, localEndpoint: 'file:///private/database' },
    { ...connector, token: 'persist-me' },
    { ...connector, hostOrigin: 'http://remote.example' },
  ]) expect(ConnectorConfigSchema.safeParse(input).success).toBe(false);
});

test('host configuration cannot silently bind public interfaces or select the connector role', () => {
  expect(HostConfigSchema.safeParse({ ...host, listen: { hostname: '0.0.0.0', port: 18080 } }).success).toBe(false);
  expect(HostConfigSchema.safeParse({ ...host, role: 'connector' }).success).toBe(false);
  expect(HostConfigSchema.safeParse({ ...host, publicOrigin: 'https://user:secret@axbridge.axsdk.ai' }).success).toBe(false);
});

test('management views and enrollment cannot leak secrets or override the approved local destination', () => {
  const view = { version: 1, bridgeId: 'alpha', revision: 1, desiredState: 'published', connection: 'ready' };
  expect(BridgeViewSchema.safeParse({ ...view, credential: 'secret' }).success).toBe(false);
  const enrollment = { version: 1, bridgeId: 'alpha', connectorId: 'connector', credential: 'issued-once', expiresAt: 1000, connection: 'registered' };
  expect(EnrollmentResultSchema.safeParse(enrollment).success).toBe(true);
  expect(EnrollmentResultSchema.safeParse({ ...enrollment, connection: 'ready' }).success).toBe(false);
  expect(EnrollmentResultSchema.safeParse({ ...enrollment, localEndpoint: 'http://private:5555/mcp' }).success).toBe(false);
});

test('operation receipts distinguish durable acceptance from applied/failed runtime outcomes', () => {
  const receipt = { version: 1, operationId: crypto.randomUUID(), bridgeId: 'alpha', revision: 1 };
  expect(OperationReceiptSchema.safeParse({ ...receipt, phase: 'failed' }).success).toBe(false);
  expect(OperationReceiptSchema.safeParse({ ...receipt, phase: 'accepted', error: 'hidden failure' }).success).toBe(false);
  expect(OperationReceiptSchema.safeParse({ ...receipt, phase: 'accepted', ready: true }).success).toBe(false);
});

test('invalid ports and zero generation/revision values are not valid wire bindings', () => {
  const assignment = { version: 1, bridgeId: 'alpha', connectorId: 'connector', bridgeRevision: 1, generation: 1, forwardPort: 39172 };
  expect(BindingAssignmentSchema.safeParse({ ...assignment, forwardPort: 0 }).success).toBe(false);
  expect(BindingAssignmentSchema.safeParse({ ...assignment, generation: 0 }).success).toBe(false);
  expect(BindingAssignmentSchema.safeParse({ ...assignment, bridgeRevision: 0 }).success).toBe(false);
});
