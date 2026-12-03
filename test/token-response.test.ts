import { expect, test } from 'bun:test';
import { readIdentityToken } from '../src/identity/token-response';

test('issuer rate limits retain bounded retry metadata without exposing provider payloads', async () => {
  const secret = 'synthetic-private-provider-' + crypto.randomUUID();
  for (const header of ['retry-after', 'x-retry-after']) {
    let failure: unknown;
    try { await readIdentityToken(new Response(secret, { status: 429, headers: { [header]: '60' } })); } catch (error) { failure = error; }
    expect(failure).toMatchObject({ code: 'identity_token_rate_limited', status: 429, retryAfterSeconds: 60 });
    expect(String(failure) + JSON.stringify(failure)).not.toContain(secret);
  }
  for (const value of ['-1', '0', '99999999999', 'invalid-private-value'])
    await expect(readIdentityToken(new Response(null, { status: 429, headers: { 'retry-after': value } }))).rejects.toMatchObject({ status: 429, retryAfterSeconds: undefined });
});

test('issuer denial and malformed success fail safely without reflecting raw token data', async () => {
  for (const status of [401, 403]) await expect(readIdentityToken(new Response('private body', { status })))
    .rejects.toMatchObject({ status: 403, code: 'identity_token_denied' });
  await expect(readIdentityToken(new Response('private body', { status: 500 }))).rejects.toMatchObject({ status: 503, code: 'identity_token_unavailable' });
  await expect(readIdentityToken(Response.json({ access_token: 'private', token_type: 'wrong' })))
    .rejects.toMatchObject({ status: 503, code: 'identity_token_invalid_response' });
});
