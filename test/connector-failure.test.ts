import { expect, test } from 'bun:test';
import { checkConnectorResponse, ConnectorFailure } from '../src/connector/failure';

test('a refused control response carries the host or issuer machine reason, bounded and token-shaped only', async () => {
  const refused = await checkConnectorResponse(Response.json({ error: 'invalid_client', error_description: 'secret stuff' }, { status: 400 }), 'renew').catch(e => e as ConnectorFailure);
  expect(refused).toBeInstanceOf(ConnectorFailure);
  expect({ code: refused.code, phase: refused.phase, httpStatus: refused.httpStatus, reason: refused.reason }).toEqual({ code: 'control_rejected', phase: 'renew', httpStatus: 400, reason: 'invalid_client' });
  const hostCode = await checkConnectorResponse(Response.json({ code: 'connector_registration_inactive' }, { status: 403 }), 'renew').catch(e => e as ConnectorFailure);
  expect([hostCode.code, hostCode.reason]).toEqual(['authorization_denied', 'connector_registration_inactive']);
  const unsafe = await checkConnectorResponse(Response.json({ error: 'Bearer ' + 'x'.repeat(60) }, { status: 400 }), 'status').catch(e => e as ConnectorFailure);
  expect(unsafe.reason).toBeUndefined();
  const text = await checkConnectorResponse(new Response('nope', { status: 409 }), 'reserve').catch(e => e as ConnectorFailure);
  expect([text.code, text.httpStatus, text.reason]).toEqual(['control_rejected', 409, undefined]);
});
