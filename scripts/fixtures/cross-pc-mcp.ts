// SSH-owned acceptance fixture. No application data outside its private temporary root.
import { join } from 'node:path';
import { hostname } from 'node:os';
import { Database } from 'bun:sqlite';
import { McpServer, createMcpHandler } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';
import { privateDirectory } from '../../src/secrets/vault-files';

const root = await privateDirectory(process.argv[2]!, false);
const db = new Database(join(root, 'synthetic-mcp.sqlite'));
db.exec('CREATE TABLE commits (id TEXT PRIMARY KEY)');
let contacts = 0;
const count = () => db.query<{ count: number }, []>('SELECT COUNT(*) AS count FROM commits').get()!.count;
const result = () => ({ content: [{ type: 'text' as const, text: JSON.stringify({ count: count(), machine: hostname(), contacts }) }], structuredContent: { count: count(), machine: hostname(), contacts } });
const handler = createMcpHandler(() => {
  const server = new McpServer({ name: 'cross-pc-synthetic-mcp', version: '1.0.0' });
  server.registerTool('read_count', { description: 'Read this second PC temporary SQLite count and machine identity', inputSchema: z.object({}) }, result);
  server.registerTool('commit', { description: 'Commit a unique key in this second PC temporary SQLite database', inputSchema: z.object({ id: z.string().uuid() }) }, ({ id }) => { db.query('INSERT OR IGNORE INTO commits VALUES (?)').run(id); return result(); });
  server.registerTool('work', { description: 'Stream progress from the second PC without mutating data', inputSchema: z.object({}) }, async (_, ctx) => {
    for (let n = 0; n < 10 && !ctx.mcpReq.signal.aborted; n++) {
      await Bun.sleep(150); if (ctx.mcpReq.signal.aborted) break;
      const token = ctx.mcpReq._meta?.progressToken;
      if (token !== undefined) await ctx.mcpReq.notify({ method: 'notifications/progress', params: { progressToken: token, progress: n + 1, total: 10 } });
    }
    return result();
  });
  return server;
});
const app = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch(request) { contacts++; return handler.fetch(request); } });
console.log(JSON.stringify({ event: 'fixture-ready', endpoint: `http://127.0.0.1:${app.port}/mcp`, machine: hostname(), pid: process.pid, runtime: Bun.version }));
try { for await (const _ of process.stdin) { /* Lifetime pipe only; no remote command protocol. */ } }
finally { await app.stop(true); db.close(true); }
