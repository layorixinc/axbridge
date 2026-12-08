import { expect, test } from 'bun:test';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';
import { PublicationSchema, discoverTools, openPublication, testPublication, type Publication } from '../src/mcp/publication';
import { chatgptSandboxHost, claudeSandboxHost } from '../src/mcp/app-view';

const inputSchema = { type: 'object', properties: { id: { type: 'string', minLength: 1 } }, required: ['id'], additionalProperties: false };
function httpPolicy(endpoint: string): Publication {
  return { version: 1, mode: 'http', endpoint, allowWrites: false, tools: [
    { name: 'read', description: 'Read one item', access: 'read', enabled: true, inputSchema,
      mapping: { kind: 'http', method: 'GET', path: '/items/{id}', pathParams: { id: 'id' }, query: { view: { literal: 'summary' } }, body: {} } },
    { name: 'write', description: 'Write one item', access: 'write', enabled: true, inputSchema,
      mapping: { kind: 'http', method: 'POST', path: '/items', pathParams: {}, query: {}, body: { id: { argument: 'id' }, kind: { literal: 'reviewed' } } } },
    { name: 'hidden', description: 'Not published', access: 'read', enabled: false, inputSchema,
      mapping: { kind: 'http', method: 'GET', path: '/hidden', pathParams: {}, query: {}, body: {} } },
  ] };
}
async function connect(publication: Awaited<ReturnType<typeof openPublication>>, legacy = false) {
  const client = new Client({ name: 'publication-test', version: '1' }, { versionNegotiation: { mode: legacy ? 'legacy' : 'auto' } });
  const transport = new StreamableHTTPClientTransport(new URL(publication.endpoint), { requestInit: { headers: { authorization: publication.authorization } } });
  await client.connect(transport);
  return { client, transport };
}

test('configured discovery hides unselected/write-denied functions and direct calls cannot bypass policy', async () => {
  let writes = 0; const paths: string[] = [];
  const app = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: request => {
    paths.push(new URL(request.url).pathname); if (request.method === 'POST') writes++;
    return Response.json({ item: 'found' });
  } });
  const lifetime = new AbortController(), publication = await openPublication({ policy: httpPolicy(app.url.origin + '/api'), signal: lifetime.signal });
  const { client, transport } = await connect(publication, true);
  try {
    expect((await client.listTools()).tools.map(tool => tool.name)).toEqual(['read']);
    expect((await client.callTool({ name: 'read', arguments: {} })).isError).toBe(true);
    expect(paths).toEqual([]);
    const result = await client.callTool({ name: 'read', arguments: { id: 'abc' } });
    expect(result.structuredContent).toEqual({ item: 'found' });
    expect(paths).toEqual(['/api/items/abc']);
    for (const name of ['write', 'hidden']) {
      const response = await fetch(publication.endpoint, { method: 'POST', headers: { authorization: publication.authorization,
        'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': client.getNegotiatedProtocolVersion()!,
        ...(transport.sessionId ? { 'mcp-session-id': transport.sessionId } : {}) },
        body: JSON.stringify({ jsonrpc: '2.0', id: crypto.randomUUID(), method: 'tools/call', params: { name, arguments: { id: 'abc' } } }) });
      expect(await response.text()).toMatch(/error|not found|not allowed/i);
    }
    expect(writes).toBe(0); expect(paths).toEqual(['/api/items/abc']);
    expect((await fetch(publication.endpoint)).status).toBe(401);
  } finally { await client.close(); await publication.close(); await app.stop(true); }
});

test('explicit HTTP mapping performs one confirmed write and refuses redirect/path escape before mutation', async () => {
  const received: unknown[] = []; let escaped = 0;
  const app = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(request) {
    if (new URL(request.url).pathname === '/api/items') { received.push(await request.json()); return Response.json({ committed: true }); }
    escaped++; return Response.redirect('http://127.0.0.1:1/private', 307);
  } });
  const policy = httpPolicy(app.url.origin + '/api'); policy.allowWrites = true;
  try {
    await expect(testPublication({ policy, name: 'write', args: { id: 'x' }, confirmWrite: false, signal: new AbortController().signal })).rejects.toThrow();
    expect(received).toEqual([]);
    const result = await testPublication({ policy, name: 'write', args: { id: 'x' }, confirmWrite: true, signal: new AbortController().signal });
    expect(result.structuredContent).toEqual({ committed: true });
    expect(received).toEqual([{ id: 'x', kind: 'reviewed' }]);
    await expect(testPublication({ policy, name: 'read', args: { id: '..' }, confirmWrite: false, signal: new AbortController().signal })).rejects.toThrow();
    expect(escaped).toBe(0);
    const rejected = await testPublication({ policy, name: 'read', args: { id: 'redirect' }, confirmWrite: false, signal: new AbortController().signal });
    expect(rejected.isError).toBe(true); expect(escaped).toBe(1); expect(received).toHaveLength(1);
    for (const endpoint of ['http://example.com:5555/api', 'http://127.0.0.2:5555/api', app.url.origin + '/api?url=http://private/'])
      expect(PublicationSchema.safeParse({ ...policy, endpoint }).success).toBe(false);
    for (const path of ['/../private', '/%2e%2e/private', '//elsewhere/private', 'http://elsewhere/']) {
      const tool = { ...policy.tools[0]!, mapping: { ...policy.tools[0]!.mapping, path } };
      expect(PublicationSchema.safeParse({ ...policy, tools: [tool] }).success).toBe(false);
    }
  } finally { await app.stop(true); }
});

test('MCP discovery is read-only; the reviewed schema is enforced and upstream drift fails closed', async () => {
  let writes = 0, changed = false;
  const handler = createMcpHandler(() => {
    const server = new McpServer({ name: 'upstream', version: '1' });
    server.registerTool('lookup', { description: 'Lookup', inputSchema: z.object(changed ? { different: z.string() } : { id: z.string() }) },
      async args => ({ content: [{ type: 'text', text: JSON.stringify(args) }], structuredContent: args }));
    server.registerTool('mutate', { inputSchema: z.object({}) }, async () => { writes++; return { content: [{ type: 'text', text: 'committed' }] }; });
    return server;
  });
  const app = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: request => handler.fetch(request) });
  try {
    const tools = await discoverTools(app.url.origin + '/mcp', new AbortController().signal);
    expect(tools.map(tool => tool.name).sort()).toEqual(['lookup', 'mutate']); expect(writes).toBe(0);
    const upstream = tools.find(tool => tool.name === 'lookup')!;
    const policy: Publication = { version: 1, mode: 'mcp', endpoint: app.url.origin + '/mcp', allowWrites: false,
      tools: [{ name: 'reviewed_lookup', description: upstream.description ?? 'Lookup', access: 'read', enabled: true,
        inputSchema: PublicationSchema.shape.tools.element.shape.inputSchema.parse(upstream.inputSchema), mapping: { kind: 'mcp', name: 'lookup' } }] };
    const publication = await openPublication({ policy, signal: new AbortController().signal });
    const { client } = await connect(publication);
    try { expect((await client.callTool({ name: 'reviewed_lookup', arguments: { id: 'stable' } })).structuredContent).toEqual({ id: 'stable' }); }
    finally { await client.close(); await publication.close(); }
    changed = true;
    await expect(openPublication({ policy, signal: new AbortController().signal })).rejects.toThrow();
    expect(writes).toBe(0);
  } finally { await handler.close(); await app.stop(true); }
});

test('the authenticated principal reaches the application only as the trusted header; per-principal context bindings are refused by the policy', async () => {
  const seen: Array<{ principal: string | null; body: unknown }> = [];
  const app = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: async request => { seen.push({ principal: request.headers.get('x-axbridge-principal'), body: await request.json() }); return Response.json({ ok: true }); } });
  const base = { version: 1 as const, mode: 'http' as const, endpoint: app.url.origin + '/api', allowWrites: false,
    tools: [{ name: 'read', description: 'Read a session', access: 'read' as const, enabled: true, inputSchema: { type: 'object', properties: { sessionId: { type: 'string' } }, required: ['sessionId'], additionalProperties: false },
      mapping: { kind: 'http' as const, method: 'POST' as const, path: '/read', pathParams: {}, query: {}, body: { sessionId: { argument: 'sessionId' }, actor: { literal: 'agent' } } } }] };
  expect(PublicationSchema.safeParse({ ...base, principals: { [JSON.stringify(['https://issuer.example/auth', 'a'])]: { sessionId: 'session-a' } } }).success).toBe(false);
  expect(PublicationSchema.safeParse({ ...base, tools: [{ ...base.tools[0]!, mapping: { ...base.tools[0]!.mapping, body: { sessionId: { fromPrincipal: 'sessionId' } } } }] }).success).toBe(false);
  const policy = PublicationSchema.parse(base);
  const lifetime = new AbortController(), publication = await openPublication({ policy, signal: lifetime.signal });
  const call = async (sessionId: string, principal?: string) => {
    const client = new Client({ name: 'principal-test', version: '1' }, { versionNegotiation: { mode: 'legacy' } });
    await client.connect(new StreamableHTTPClientTransport(new URL(publication.endpoint), { requestInit: { headers: { authorization: publication.authorization, ...(principal ? { 'x-axbridge-principal': principal } : {}) } } }));
    try { return await client.callTool({ name: 'read', arguments: { sessionId } }); } finally { await client.close(); }
  };
  try {
    const a = JSON.stringify(['https://issuer.example/auth', 'a']);
    expect((await call('any-session', a)).isError).toBeFalsy(); expect((await call('other-session')).isError).toBeFalsy();
    expect(seen).toEqual([{ principal: a, body: { sessionId: 'any-session', actor: 'agent' } }, { principal: null, body: { sessionId: 'other-session', actor: 'agent' } }]);
  } finally { await publication.close(); await app.stop(true); }
});

test('MCP calls that keep reporting progress run up to the total limit while silent calls end at the idle limit', async () => {
  const handler = createMcpHandler(() => { const server = new McpServer({ name: 'slow', version: '1' });
    server.registerTool('ticking', { description: 'Progress every 300 ms', inputSchema: z.object({ ms: z.number().int() }) }, async ({ ms }, context) => {
      const token = context.mcpReq._meta?.progressToken; const started = Date.now();
      while (Date.now() - started < ms) { await Bun.sleep(300); if (token !== undefined) await context.mcpReq.notify({ method: 'notifications/progress', params: { progressToken: token, progress: Date.now() - started } }); }
      return { content: [{ type: 'text', text: 'done' }] }; });
    server.registerTool('silent', { description: 'No progress', inputSchema: z.object({ ms: z.number().int() }) }, async ({ ms }) => { await Bun.sleep(ms); return { content: [{ type: 'text', text: 'late' }] }; });
    return server; });
  const app = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: request => handler.fetch(request) });
  const lifetime = new AbortController();
  const tools = await discoverTools(app.url.origin + '/', lifetime.signal);
  const policy: Publication = { version: 1, mode: 'mcp', endpoint: app.url.origin + '/', allowWrites: true, tools: tools.map(tool => ({ name: tool.name, description: tool.description ?? tool.name, access: 'write', enabled: true,
    inputSchema: PublicationSchema.shape.tools.element.shape.inputSchema.parse(tool.inputSchema), mapping: { kind: 'mcp', name: tool.name } })) };
  const publication = await openPublication({ policy, signal: lifetime.signal, limits: { idleMs: 1500, totalMs: 6000 } });
  const { client } = await connect(publication, true);
  try {
    const started = Date.now();
    const ticking = await client.callTool({ name: 'ticking', arguments: { ms: 3500 } }, { timeout: 20000, resetTimeoutOnProgress: true });
    expect(ticking.isError).toBeFalsy(); expect(Date.now() - started).toBeGreaterThanOrEqual(3400);
    const silent = await client.callTool({ name: 'silent', arguments: { ms: 3000 } }, { timeout: 20000 });
    expect(silent.isError).toBe(true);
    const exhausted = await client.callTool({ name: 'ticking', arguments: { ms: 9000 } }, { timeout: 20000, resetTimeoutOnProgress: true });
    expect(exhausted.isError).toBe(true);
  } finally { await client.close(); await publication.close(); await handler.close(); await app.stop(true); }
}, 40000);

test('MCP App metadata and ui:// resources pass through only for reviewed tools that opt in; other resources stay hidden', async () => {
  const html = '<!doctype html><p>view</p>';
  const handler = createMcpHandler(() => {
    const server = new McpServer({ name: 'upstream', version: '1' });
    server.registerTool('board', { description: 'Board', inputSchema: z.object({}), _meta: { ui: { resourceUri: 'ui://upstream/board.html', visibility: ['model', 'app'] } } },
      async () => ({ content: [{ type: 'text', text: 'ok' }] }));
    server.registerResource('board-view', 'ui://upstream/board.html', { mimeType: 'text/html;profile=mcp-app', _meta: { ui: { csp: { frameDomains: ['https://app.example'] } } } },
      async uri => ({ contents: [{ uri: uri.href, mimeType: 'text/html;profile=mcp-app', text: html, _meta: { ui: { csp: { frameDomains: ['https://app.example'] } } } }] }));
    server.registerResource('secret', 'file:///secret.txt', { mimeType: 'text/plain' }, async uri => ({ contents: [{ uri: uri.href, mimeType: 'text/plain', text: 'private' }] }));
    server.registerResource('huge', 'ui://upstream/huge.html', { mimeType: 'text/html;profile=mcp-app' }, async uri => ({ contents: [{ uri: uri.href, mimeType: 'text/html;profile=mcp-app', text: 'x'.repeat(2 * 1024 * 1024) }] }));
    server.registerResource('wrong-type', 'ui://upstream/data.json', { mimeType: 'application/json' }, async uri => ({ contents: [{ uri: uri.href, mimeType: 'application/json', text: '{}' }] }));
    return server;
  });
  const app = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: request => handler.fetch(request) });
  try {
    const tools = await discoverTools(app.url.origin + '/mcp', new AbortController().signal);
    const upstream = tools.find(tool => tool.name === 'board')!;
    expect(upstream.ui).toEqual({ resourceUri: 'ui://upstream/board.html', visibility: ['model', 'app'] });
    const base = { description: 'Board', access: 'read' as const, enabled: true, inputSchema: PublicationSchema.shape.tools.element.shape.inputSchema.parse(upstream.inputSchema), mapping: { kind: 'mcp' as const, name: 'board' } };
    const policy: Publication = { version: 1, mode: 'mcp', endpoint: app.url.origin + '/mcp', allowWrites: false,
      tools: [{ name: 'board', ...base, ui: { resourceUri: 'ui://upstream/board.html', visibility: ['model', 'app'] } }, { name: 'board_plain', ...base }] };
    const publication = await openPublication({ policy, signal: new AbortController().signal });
    const { client } = await connect(publication);
    try {
      const listed = (await client.listTools()).tools;
      expect(listed.find(tool => tool.name === 'board')!._meta).toEqual({ ui: { resourceUri: 'ui://upstream/board.html', visibility: ['model', 'app'] } });
      expect(listed.find(tool => tool.name === 'board_plain')!._meta?.ui).toBeUndefined();
      const resources = (await client.listResources()).resources.map(resource => resource.uri);
      expect(resources).toEqual(['ui://upstream/board.html']);
      const read = await client.readResource({ uri: 'ui://upstream/board.html' });
      expect(read.contents).toEqual([{ uri: 'ui://upstream/board.html', mimeType: 'text/html;profile=mcp-app', text: html, _meta: { ui: { csp: { frameDomains: ['https://app.example'] } } } }]);
      await expect(client.readResource({ uri: 'file:///secret.txt' })).rejects.toThrow();
      await expect(client.readResource({ uri: 'ui://upstream/huge.html' })).rejects.toThrow();
      await expect(client.readResource({ uri: 'ui://upstream/data.json' })).rejects.toThrow();
    } finally { await client.close(); await publication.close(); }
  } finally { await handler.close(); await app.stop(true); }
});

test('a publication with an approved app origin offers open_app_view whose view frames the app host with the relay-supplied grant; without the grant it falls back to a link', async () => {
  const app = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => Response.json({ ok: true }) });
  try {
    const policy = { ...httpPolicy(app.url.origin + '/api'), allowWrites: false };
    const plain = await openPublication({ policy, signal: new AbortController().signal });
    const { client: plainClient } = await connect(plain);
    try { expect((await plainClient.listTools()).tools.map(tool => tool.name)).not.toContain('open_app_view'); }
    finally { await plainClient.close(); await plain.close(); }
    const publication = await openPublication({ policy, signal: new AbortController().signal, appView: { origin: app.url.origin } });
    const relayHeaders = (extra: Record<string, string>) => ({ authorization: publication.authorization, 'x-axbridge-principal': 'owner', ...extra });
    const client = new Client({ name: 'publication-test', version: '1' });
    await client.connect(new StreamableHTTPClientTransport(new URL(publication.endpoint), { requestInit: { headers: relayHeaders({ 'x-axbridge-app-view': 'canvas.agxbridge.test g-one-0123456789abcdef' }) } }));
    try {
      const listed = (await client.listTools()).tools.find(tool => tool.name === 'open_app_view')!;
      expect(listed.annotations?.readOnlyHint).toBe(true);
      expect(listed._meta).toEqual({ ui: { resourceUri: 'ui://axbridge/app-view.html', visibility: ['model', 'app'] } });
      const result = await client.callTool({ name: 'open_app_view', arguments: { path: '/#session-1' } });
      expect(result.isError).toBeFalsy();
      // The frame redeems the one-time grant; the new-tab link must never reuse it (it would already be spent): it is the plain app address, signed in like any browser visit.
      expect(result.structuredContent).toEqual({ url: 'https://canvas.agxbridge.test/_axbridge/session?grant=g-one-0123456789abcdef&partitioned=1&next=%2F%23session-1', openUrl: 'https://canvas.agxbridge.test/#session-1', appHost: 'canvas.agxbridge.test' });
      expect(result._meta).toEqual({ ui: { resourceUri: 'ui://axbridge/app-view.html' } });
      const view = await client.readResource({ uri: 'ui://axbridge/app-view.html' });
      const content = view.contents[0] as { mimeType: string; text: string; _meta?: unknown };
      expect(content.mimeType).toBe('text/html;profile=mcp-app');
      expect(content._meta).toEqual({ ui: { csp: { frameDomains: ['https://canvas.agxbridge.test'] }, domain: claudeSandboxHost('https://canvas.agxbridge.test/mcp'), prefersBorder: true } });
      expect(claudeSandboxHost('https://example.com/mcp')).toBe('c3d80a4ed901ee05b21755a88273b4a4.claudemcpcontent.com'); // value documented by Claude
      // ChatGPT frames the view under the declared ui.domain (observed live for axcanvas.agxbridge.ai).
      expect(chatgptSandboxHost('https://axcanvas.agxbridge.ai/mcp')).toBe('55863aff8e70c00cfef88446f8fbb076-claudemcpcontent-com.web-sandbox.oaiusercontent.com');
      expect(content.text).toContain("createElement('iframe')"); expect(content.text).toContain('ui/open-link'); expect(content.text).toContain('data.openUrl'); expect(content.text).not.toContain('g-one-0123456789abcdef'); // the grant travels in the tool result, never in the shared shell
      // Paths outside the app (other origins, protocol-relative) are refused.
      expect((await client.callTool({ name: 'open_app_view', arguments: { path: 'https://evil.test/' } })).isError).toBe(true);
    } finally { await client.close(); }
    const noGrant = new Client({ name: 'publication-test', version: '1' });
    await noGrant.connect(new StreamableHTTPClientTransport(new URL(publication.endpoint), { requestInit: { headers: relayHeaders({}) } }));
    try { expect((await noGrant.callTool({ name: 'open_app_view', arguments: {} })).isError).toBe(true); }
    finally { await noGrant.close(); await publication.close(); }
  } finally { await app.stop(true); }
});
