import { expect, test } from 'bun:test';
import { testPublication, type Publication } from '../src/mcp/publication';
test('JSON-escaped bearer values in upstream results are refused instead of disclosed', async () => {
 const secret = 'synthetic"private';
 const app = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => Response.json({ value: secret }) });
 const policy: Publication = { version: 1, mode: 'http', endpoint: app.url.origin + '/api', allowWrites: false, tools: [{ name: 'read', description: 'Read', access: 'read', enabled: true, inputSchema: { type: 'object', properties: {} }, mapping: { kind: 'http', method: 'GET', path: '/read', pathParams: {}, query: {}, body: {} } }] };
 try { const result = await testPublication({ policy, name: 'read', args: {}, confirmWrite: false, bearerToken: secret, signal: new AbortController().signal });
  expect(result.isError).toBe(true); expect(JSON.stringify(result)).not.toContain('private');
 } finally { await app.stop(true); }
});
