import { expect, test } from 'bun:test';
import { importToolManifest } from '../src/mcp/manifest';
import { testPublication } from '../src/mcp/publication';

function manifestFor(origin: string, overrides: Record<string, unknown> = {}) {
  return { version: 1, endpoint: origin + '/api', tools: [
    { name: 'list', description: 'List sessions', access: 'read', inputSchema: { type: 'object', properties: { requestId: { type: 'string' } }, required: ['requestId'], additionalProperties: false },
      http: { method: 'POST', path: '/agent/v1', pathParams: {}, query: {}, body: { requestId: { argument: 'requestId' }, tool: { literal: 'session_list' }, actor: { literal: 'agent' } } } },
    { name: 'commit', description: 'Commit', access: 'write', inputSchema: { type: 'object', properties: { requestId: { type: 'string' }, sessionId: { type: 'string' } }, required: ['requestId', 'sessionId'], additionalProperties: false },
      http: { method: 'POST', path: '/agent/v1', pathParams: {}, query: {}, body: { requestId: { argument: 'requestId' }, sessionId: { argument: 'sessionId' }, tool: { literal: 'graph_commit' }, actor: { literal: 'agent' } } } },
  ], ...overrides };
}

test('a loopback server manifest imports as an all-disabled publication validated by the publication schema', async () => {
  const received: unknown[] = [];
  let origin = '';
  const app = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(request): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (path === '/manifest.json') return Response.json(manifestFor(origin));
    if (path === '/redirecting.json') return Response.redirect(origin + '/manifest.json', 302);
    if (path === '/other-origin.json') return Response.json(manifestFor('http://127.0.0.1:1'));
    if (path === '/escape.json') return Response.json(manifestFor(origin, { tools: [{ ...manifestFor(origin).tools[0], http: { method: 'POST', path: '/../admin', pathParams: {}, query: {}, body: {} } }] }));
    if (path === '/pattern.json') return Response.json(manifestFor(origin, { tools: [{ ...manifestFor(origin).tools[0], inputSchema: { type: 'object', properties: { requestId: { type: 'string', pattern: '^(a+)+$' } }, additionalProperties: false } }] }));
    if (path === '/preenabled.json') return Response.json(manifestFor(origin, { allowWrites: true, tools: manifestFor(origin).tools.map(t => ({ ...t, enabled: true })) }));
    if (path === '/api/agent/v1' && request.method === 'POST') { received.push(await request.json()); return Response.json({ ok: true, result: { sessions: [] } }); }
    return new Response(null, { status: 404 });
  } });
  origin = app.url.origin;
  const signal = new AbortController().signal;
  try {
    const policy = await importToolManifest(origin + '/manifest.json', signal);
    expect(policy.mode).toBe('http'); expect(policy.endpoint).toBe(origin + '/api'); expect(policy.allowWrites).toBe(false);
    expect(policy.tools.map(t => [t.name, t.access, t.enabled])).toEqual([['list', 'read', false], ['commit', 'write', false]]);
    const result = await testPublication({ policy: { ...policy, tools: policy.tools.map(t => ({ ...t, enabled: true })) }, name: 'list', args: { requestId: 'r1' }, confirmWrite: false, signal });
    expect(result.isError).toBeFalsy(); expect(received).toEqual([{ requestId: 'r1', tool: 'session_list', actor: 'agent' }]);
    // Pre-enabled tools or allowWrites in the document never survive import.
    const pre = await importToolManifest(origin + '/preenabled.json', signal);
    expect(pre.allowWrites).toBe(false); expect(pre.tools.every(t => !t.enabled)).toBe(true);
    for (const [path, code] of [['/redirecting.json', 'manifest_unavailable'], ['/other-origin.json', 'manifest_origin_rejected'], ['/escape.json', 'manifest_rejected'], ['/pattern.json', 'manifest_rejected'], ['/missing.json', 'manifest_unavailable']] as const)
      await expect(importToolManifest(origin + path, signal)).rejects.toThrow(code);
    await expect(importToolManifest('http://example.invalid/manifest.json', signal)).rejects.toThrow('manifest_origin_rejected');
    await expect(importToolManifest(origin + '/manifest.json?x=1', signal)).rejects.toThrow('manifest_origin_rejected');
  } finally { await app.stop(true); }
});
