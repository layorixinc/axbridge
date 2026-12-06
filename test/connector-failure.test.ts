import { expect, test } from 'bun:test';
import { checkConnectorResponse, ConnectorFailure } from '../src/connector/failure';
const refusal = async (response: Response, phase: Parameters<typeof checkConnectorResponse>[1]) => { try { await checkConnectorResponse(response, phase); } catch (e) { return e as ConnectorFailure; } throw new Error('expected refusal'); };

test('a refused control response carries the host or issuer machine reason, bounded and token-shaped only', async () => {
  const refused = await refusal(Response.json({ error: 'invalid_client', error_description: 'secret stuff' }, { status: 400 }), 'renew');
  expect(refused).toBeInstanceOf(ConnectorFailure);
  expect({ code: refused.code, phase: refused.phase, httpStatus: refused.httpStatus, reason: refused.reason }).toEqual({ code: 'control_rejected', phase: 'renew', httpStatus: 400, reason: 'invalid_client' });
  const hostCode = await refusal(Response.json({ code: 'connector_registration_inactive' }, { status: 403 }), 'renew');
  expect([hostCode.code, hostCode.reason]).toEqual(['authorization_denied', 'connector_registration_inactive']);
  const unsafe = await refusal(Response.json({ error: 'Bearer ' + 'x'.repeat(60) }, { status: 400 }), 'status');
  expect(unsafe.reason).toBeUndefined();
  const text = await refusal(new Response('nope', { status: 409 }), 'reserve');
  expect([text.code, text.httpStatus, text.reason]).toEqual(['control_rejected', 409, undefined]);
});
