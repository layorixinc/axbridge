// Disposable verification app, never product routing or a production database.
import { Database } from 'bun:sqlite';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir, hostname } from 'node:os';
import { join } from 'node:path';
import * as z from 'zod/v4';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
const root = await mkdtemp(join(tmpdir(), 'axbridge-guided-app-')), db = new Database(join(root, 'synthetic.sqlite'));
db.run('CREATE TABLE commits (id TEXT PRIMARY KEY, source TEXT NOT NULL)');
const nonce = crypto.randomUUID(); let commitCalls = 0, hiddenCalls = 0, readCalls = 0, httpCalls = 0;
const receipt = () => ({ nonce, commits: db.query<{ id: string; source: string }, []>('SELECT id,source FROM commits ORDER BY id').all(), commitCalls, hiddenCalls, readCalls, httpCalls, machine: hostname() });
const commit = (id: string, source: string) => { commitCalls++; db.query('INSERT OR IGNORE INTO commits VALUES (?,?)').run(id, source); return receipt(); };
const result = (value: object) => ({ content: [{ type: 'text' as const, text: JSON.stringify(value) }], structuredContent: value });
const handler = createMcpHandler(() => {
 const server = new McpServer({ name: 'guided-disposable-app', version: '1' });
 server.registerTool('read', { description: 'Read the disposable verification receipt', inputSchema: z.object({}), annotations: { readOnlyHint: true } }, () => { readCalls++; return result(receipt()); });
 server.registerTool('commit', { description: 'Commit one explicitly authorized disposable write', inputSchema: z.object({ id: z.string().min(1).max(128) }) }, ({ id }) => result(commit(id, 'mcp')));
 server.registerTool('hidden', { description: 'Not approved for publication', inputSchema: z.object({}) }, () => { hiddenCalls++; return result(receipt()); });
 return server;
});
const app = Bun.serve({ hostname: '127.0.0.1', port: 0, idleTimeout: 40, maxRequestBodySize: 65536, async fetch(request) {
 const path = new URL(request.url).pathname;
 if (path === '/mcp') return handler.fetch(request);
 if (path === '/api/read' && request.method === 'GET') { httpCalls++; return Response.json(receipt()); }
 if (path === '/api/commit' && request.method === 'POST') { const args = z.object({ id: z.string().min(1).max(128) }).strict().safeParse(await request.json());
  if (!args.success) return new Response(null, { status: 400 }); httpCalls++; return Response.json(commit(args.data.id, 'http')); }
 return new Response(null, { status: 404 });
} });
console.log(JSON.stringify({ event: 'fixture_ready', endpoint: app.url.origin + '/mcp', httpEndpoint: app.url.origin + '/api', machine: hostname(), nonce }));
try {
 let text = ''; reading: for await (const chunk of process.stdin) { text += chunk.toString(); let end: number;
  while ((end = text.indexOf('\n')) !== -1) { const line = text.slice(0, end).trim(); text = text.slice(end + 1);
   if (line === 'q') break reading; else if (line === 'receipt') console.log(JSON.stringify({ event: 'fixture_receipt', ...receipt() }));
  }
 }
} finally { await handler.close(); await app.stop(true); db.close(); await rm(root, { recursive: true, force: true }); console.log(JSON.stringify({ event: 'fixture_cleaned' })); }
