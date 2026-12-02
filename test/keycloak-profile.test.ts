import { expect, test } from 'bun:test';
import { createKeycloakRealm } from '../src/identity/keycloak';

test('invalid provisioning audiences cannot disclose accidental secret input through errors', () => {
  const secret = 'synthetic-private-bootstrap-' + crypto.randomUUID();
  let failure: unknown;
  try {
    createKeycloakRealm({ realm: 'isolated', ownerClientId: 'owner', ownerClientSecret: secret,
      ownerAudience: secret, connectorAudience: 'https://connector.example' });
  } catch (error) { failure = error; }
  expect(failure).toBeInstanceOf(TypeError);
  expect(String(failure)).not.toContain(secret);
  expect(JSON.stringify(failure)).not.toContain(secret);
});
