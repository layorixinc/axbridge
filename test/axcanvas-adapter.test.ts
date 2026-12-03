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
test('axcanvas adapter binds one approved session, preserves upstream conflicts and refuses unknown sessions', async () => {
 const canvas = await isolatedCanvas(), signal = new AbortController().signal;
 try {
  const sessionId = 'approved-' + crypto.randomUUID(), other = 'other-' + crypto.randomUUID();
  expect((await canvas.call(sessionId, 'session_open', { title: 'Adapter proof' })).ok).toBe(true);
  expect((await canvas.call(other, 'session_open', { title: 'Must stay isolated' })).ok).toBe(true);
  await expect(buildAxcanvasPublication({ origin: canvas.origin, sessionId: 'missing-' + crypto.randomUUID(), allowWrites: true, signal })).rejects.toThrow('canvas_session_not_found');
  const policy = await buildAxcanvasPublication({ origin: canvas.origin, sessionId, allowWrites: true, signal });
  expect(policy.mode).toBe('http'); expect(policy.tools.map(t => t.name)).toContain('graph_commit');
  expect(policy.tools.find(t => t.name === 'graph_read')?.access).toBe('read'); expect(policy.tools.find(t => t.name === 'graph_commit')?.access).toBe('write');
  expect(JSON.stringify(policy)).not.toContain('"pattern"');
  const read = await testPublication({ policy, name: 'graph_read', args: { requestId: crypto.randomUUID(), arguments: {} }, confirmWrite: false, signal });
  expect(read.isError).toBeFalsy(); expect((read.structuredContent as { result: { sessionId: string; revision: number } }).result.sessionId).toBe(sessionId);
  // A model-supplied sessionId in arguments is rejected before any upstream request.
  await expect(testPublication({ policy, name: 'graph_read', args: { requestId: crypto.randomUUID(), arguments: { sessionId: other } }, confirmWrite: false, signal })).rejects.toThrow('invalid_tool_arguments');
  const node = { id: 'adapter-node', kind: 'claim', label: 'Adapter', detail: 'Written through axbridge', status: 'proposed', sources: [] };
  const commit = await testPublication({ policy, name: 'graph_commit', args: { requestId: crypto.randomUUID(), arguments: { baseRevision: 0, answerId: 'adapter-1', nodes: [node], edges: [] } }, confirmWrite: true, signal });
  expect(commit.isError).toBeFalsy();
  const stale = await testPublication({ policy, name: 'graph_commit', args: { requestId: crypto.randomUUID(), arguments: { baseRevision: 0, answerId: 'adapter-2', nodes: [node], edges: [] } }, confirmWrite: true, signal });
  expect(stale.isError).toBe(true); expect((stale.structuredContent as { error: { code: string } }).error.code).toBe('REVISION_CONFLICT');
  expect((await canvas.call(other, 'graph_read', {})).result?.revision).toBe(0);
  expect((await canvas.call(sessionId, 'graph_read', {})).result?.revision).toBe(1);
 } finally { await canvas.close(); }
}, 60000);

test('principal-bound adapter maps each principal to its own existing session and rejects unknown sessions', async () => {
  const canvas = await isolatedCanvas(), signal = new AbortController().signal;
  try {
    const a = 'owner-' + crypto.randomUUID().slice(0, 8), b = 'member-' + crypto.randomUUID().slice(0, 8);
    const pa = JSON.stringify(['https://issuer.example/auth', 'a']), pb = JSON.stringify(['https://issuer.example/auth', 'b']);
    await canvas.call(a, 'session_open', { title: 'Owner canvas' }); await canvas.call(b, 'session_open', { title: 'Member canvas' });
    await expect(buildAxcanvasPublication({ origin: canvas.origin, principals: { [pa]: a, [pb]: 'missing-' + crypto.randomUUID().slice(0, 8) }, allowWrites: false, signal })).rejects.toThrow('canvas_session_not_found');
    const policy = await buildAxcanvasPublication({ origin: canvas.origin, principals: { [pa]: a, [pb]: b }, allowWrites: false, signal });
    expect(policy.principals).toEqual({ [pa]: { sessionId: a }, [pb]: { sessionId: b } });
    expect(policy.tools[0]!.mapping.kind === 'http' && policy.tools[0]!.mapping.body.sessionId).toEqual({ fromPrincipal: 'sessionId' });
  } finally { await canvas.close(); }
}, 60000);
