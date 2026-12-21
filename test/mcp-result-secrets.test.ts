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

test('a large but bounded upstream result (canvas feedback with review snapshots) passes; only the byte and depth bounds reject', async () => {
 // Shape of a real axcanvas feedback_read: ~7,000 JSON values in ~120 KB.
 const node = (i: number) => ({ id: 'n' + i, kind: 'concept', label: 'Node ' + i, detail: 'x'.repeat(40), status: 'active', sources: [] });
 const snapshot = { nodes: Array.from({ length: 300 }, (_, i) => node(i)), edges: Array.from({ length: 300 }, (_, i) => ({ id: 'e' + i, source: 'n' + i, target: 'n' + (i + 1) })) };
 let body: unknown = { ok: true, result: { feedback: [{ id: 'f1', review: { before: snapshot, after: snapshot } }] } };
 const app = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => Response.json(body) });
 const policy: Publication = { version: 1, mode: 'http', endpoint: app.url.origin + '/api', allowWrites: false, tools: [{ name: 'read', description: 'Read', access: 'read', enabled: true, inputSchema: { type: 'object', properties: {} }, mapping: { kind: 'http', method: 'GET', path: '/read', pathParams: {}, query: {}, body: {} } }] };
 const call = () => testPublication({ policy, name: 'read', args: {}, confirmWrite: false, signal: new AbortController().signal });
 try {
  const large = await call();
  expect(large.isError).toBeUndefined();
  expect((large.structuredContent as any).result.feedback[0].review.after.nodes).toHaveLength(300);
  // Depth stays bounded.
  let deep: unknown = 'leaf'; for (let i = 0; i < 40; i++) deep = [deep];
  body = { deep };
  expect((await call()).isError).toBe(true);
 } finally { await app.stop(true); }
});
