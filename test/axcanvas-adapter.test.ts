import { expect, test } from 'bun:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildAxcanvasPublication } from '../src/adapters/axcanvas';
import { testPublication } from '../src/mcp/publication';
const AXCANVAS = 'D:/PROJECTS/axcanvas/dist/src/cli.js';
async function isolatedCanvas() {
 const root = await mkdtemp(join(tmpdir(), 'axbridge-axcanvas-adapter-'));
 const child = Bun.spawn(['node', AXCANVAS, 'serve', '--port', '0', '--db', join(root, 'graph.sqlite')], { stdin: 'ignore', stdout: 'pipe', stderr: 'pipe' });
 let origin = '', text = '';
 for await (const chunk of child.stdout) { text += new TextDecoder().decode(chunk); const match = /AXCANVAS_READY (http:\/\/127\.0\.0\.1:\d+)/.exec(text); if (match) { origin = match[1]!; break; } }
 if (!origin) throw new Error('Isolated axcanvas did not start');
 const call = async (sessionId: string | undefined, tool: string, args: object) => {
  const response = await fetch(origin + '/api/agent/v1', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ requestId: crypto.randomUUID(), sessionId, tool, arguments: args }) });
  return await response.json() as { ok: boolean; result?: Record<string, unknown>; error?: { code: string } };
 };
 return { origin, call, async close() { child.kill(); await child.exited; await rm(root, { recursive: true, force: true }); } };
}
test('axcanvas adapter is session-agnostic: callers open and address sessions through the published tools and upstream conflicts are preserved', async () => {
 const canvas = await isolatedCanvas(), signal = new AbortController().signal;
 try {
  const policy = await buildAxcanvasPublication({ origin: canvas.origin, allowWrites: true, signal });
  expect(policy.mode).toBe('http'); expect(policy.tools.map(t => t.name)).toContain('graph_commit'); expect(policy.tools.map(t => t.name)).toContain('session_open');
  expect(policy.tools.find(t => t.name === 'graph_read')?.access).toBe('read'); expect(policy.tools.find(t => t.name === 'graph_commit')?.access).toBe('write');
  expect(JSON.stringify(policy)).not.toContain('"pattern"'); expect(JSON.stringify(policy)).not.toContain('fromPrincipal'); expect('principals' in policy).toBe(false);
  // The publication never carries a session itself: bodies forward requestId, the caller's arguments, the caller's sessionId where the registry requires one, the fixed tool name and actor.
  const first = 'first-' + crypto.randomUUID().slice(0, 8), second = 'second-' + crypto.randomUUID().slice(0, 8);
  for (const tool of policy.tools) expect(tool.mapping.kind === 'http' && Object.keys(tool.mapping.body).sort()).toEqual((tool.inputSchema.required as string[]).includes('sessionId') ? ['actor', 'arguments', 'requestId', 'sessionId', 'tool'] : ['actor', 'arguments', 'requestId', 'tool']);
  const opened = await testPublication({ policy, name: 'session_open', args: { requestId: crypto.randomUUID(), sessionId: first, arguments: { title: 'Opened through axbridge' } }, confirmWrite: true, signal });
  expect(opened.isError).toBeFalsy();
  expect((await canvas.call(first, 'graph_read', {})).ok).toBe(true);
  await testPublication({ policy, name: 'session_open', args: { requestId: crypto.randomUUID(), sessionId: second, arguments: { title: 'Second session' } }, confirmWrite: true, signal });
  const read = await testPublication({ policy, name: 'graph_read', args: { requestId: crypto.randomUUID(), sessionId: first, arguments: {} }, confirmWrite: false, signal });
  expect(read.isError).toBeFalsy(); expect((read.structuredContent as { result: { sessionId: string } }).result.sessionId).toBe(first);
  const node = { id: 'adapter-node', kind: 'claim', label: 'Adapter', detail: 'Written through axbridge', status: 'proposed', sources: [] };
  const commit = await testPublication({ policy, name: 'graph_commit', args: { requestId: crypto.randomUUID(), sessionId: first, arguments: { baseRevision: 0, answerId: 'adapter-1', nodes: [node], edges: [] } }, confirmWrite: true, signal });
  expect(commit.isError).toBeFalsy();
  const stale = await testPublication({ policy, name: 'graph_commit', args: { requestId: crypto.randomUUID(), sessionId: first, arguments: { baseRevision: 0, answerId: 'adapter-2', nodes: [node], edges: [] } }, confirmWrite: true, signal });
  expect(stale.isError).toBe(true); expect((stale.structuredContent as { error: { code: string } }).error.code).toBe('REVISION_CONFLICT');
  expect((await canvas.call(second, 'graph_read', {})).result?.revision).toBe(0);
  expect((await canvas.call(first, 'graph_read', {})).result?.revision).toBe(1);
  // An unknown session is the application's answer, not the gateway's.
  const unknown = await testPublication({ policy, name: 'graph_read', args: { requestId: crypto.randomUUID(), sessionId: 'missing-' + crypto.randomUUID().slice(0, 8), arguments: {} }, confirmWrite: false, signal });
  expect(unknown.isError).toBe(true);
 } finally { await canvas.close(); }
}, 60000);

test('tools the registry marks as session-free (tools_list, session_list) publish and call without a sessionId', async () => {
 const canvas = await isolatedCanvas(), signal = new AbortController().signal;
 try {
  const policy = await buildAxcanvasPublication({ origin: canvas.origin, allowWrites: false, tools: ['tools_list', 'session_list', 'graph_read'], signal });
  const free = policy.tools.filter(t => ['tools_list', 'session_list'].includes(t.name)), bound = policy.tools.find(t => t.name === 'graph_read')!;
  expect(free.length).toBe(2);
  for (const t of free) { expect(t.inputSchema.required as string[]).toEqual(['requestId', 'arguments']); expect(Object.keys((t.inputSchema.properties as object))).not.toContain('sessionId'); expect(t.mapping.kind === 'http' && 'sessionId' in t.mapping.body).toBe(false); }
  expect(bound.inputSchema.required).toContain('sessionId');
  await canvas.call('listed-' + crypto.randomUUID().slice(0, 8), 'session_open', { title: 'Listed' });
  const listed = await testPublication({ policy, name: 'session_list', args: { requestId: crypto.randomUUID(), arguments: {} }, confirmWrite: false, signal });
  expect(listed.isError).toBeFalsy(); expect((listed.structuredContent as { result: { sessions: Array<{ title: string }> } }).result.sessions.map(s => s.title)).toEqual(['Listed']);
 } finally { await canvas.close(); }
}, 60000);
