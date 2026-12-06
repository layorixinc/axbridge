import * as z from 'zod/v4';
import { parsePublication, type Publication, type PublicationTool } from '../mcp/policy';
import { jsonSafe, localEndpoint, type JsonValue } from '../mcp/policy';

/** axcanvas carries the session in its request envelope. The adapter publishes it as a plain caller input (shape only): which sessions a principal may use is the application's decision. */
const sessionIdInput = { type: 'string', minLength: 1, maxLength: 128, description: 'axcanvas session ID. Open one with session_open; axcanvas decides whether this principal may use it.' };
const descriptorSchema = z.object({ name: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/), description: z.string().min(1).max(2048),
 inputSchema: z.record(z.string(), z.unknown()), annotations: z.object({ readOnlyHint: z.boolean() }).loose(), sessionRequired: z.boolean() }).loose();
const registrySchema = z.object({ ok: z.literal(true), result: z.object({ version: z.literal('1'), tools: z.array(descriptorSchema).min(1).max(32) }).loose() }).loose();
const MAX_SCHEMA = 24576;
/** The reviewed adapter drops executable regex keywords; axcanvas validates every request server-side. */
function reviewed(value: unknown, depth = 0): JsonValue {
 if (depth > 24) throw new Error('canvas_schema_rejected');
 if (Array.isArray(value)) return value.map(item => reviewed(item, depth + 1));
 if (value && typeof value === 'object') {
  const result: Record<string, JsonValue> = {};
  for (const [key, child] of Object.entries(value)) {
   if (['pattern', 'patternProperties', 'format'].includes(key)) continue;
   if (['__proto__', 'prototype', 'constructor'].includes(key) || key === '$ref') throw new Error('canvas_schema_rejected');
   result[key] = reviewed(child, depth + 1);
  }
  return result;
 }
 if (value === null || ['string', 'boolean'].includes(typeof value) || (typeof value === 'number' && Number.isFinite(value))) return value as JsonValue;
 throw new Error('canvas_schema_rejected');
}
async function callCanvas(origin: string, tool: string, args: object, signal: AbortSignal) {
 const response = await fetch(origin + '/api/agent/v1', { method: 'POST', redirect: 'error', proxy: false, signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]),
  headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify({ requestId: crypto.randomUUID(), tool, arguments: args, actor: 'agent' }) });
 const reader = response.body?.getReader(), parts: Uint8Array[] = []; let length = 0;
 if (!reader) throw new Error('canvas_unavailable');
 try {
  for (;;) { const { value, done } = await reader.read(); if (done) break; length += value.length; if (length > 262144) throw new Error('canvas_registry_rejected'); parts.push(value); }
 } finally { await reader.cancel().catch(() => {}); }
 let body: unknown; try { body = JSON.parse(Buffer.concat(parts, length).toString('utf8')); } catch { throw new Error('canvas_unavailable'); }
 return { status: response.status, body };
}
/** Publishes every axcanvas registry tool as an HTTP function; the adapter adds requestId, the fixed tool name and actor, nothing else. */
export async function buildAxcanvasPublication(options: { origin: string; allowWrites: boolean; tools?: readonly string[]; signal: AbortSignal }): Promise<Publication> {
 const endpoint = options.origin + '/api';
 let parsed: URL; try { parsed = new URL(options.origin); } catch { throw new Error('canvas_origin_rejected'); }
 if (parsed.origin !== options.origin || !localEndpoint(endpoint)) throw new Error('canvas_origin_rejected');
 const registry = registrySchema.safeParse((await callCanvas(options.origin, 'tools_list', {}, options.signal)).body);
 if (!registry.success) throw new Error('canvas_registry_rejected');
 const selected = options.tools ? new Set(options.tools) : undefined;
 const tools: PublicationTool[] = [];
 for (const descriptor of registry.data.result.tools) {
  if (selected && !selected.has(descriptor.name)) continue;
  const input = reviewed(descriptor.inputSchema);
  if (!input || typeof input !== 'object' || Array.isArray(input) || input.type !== 'object' || Buffer.byteLength(JSON.stringify(input)) > MAX_SCHEMA || !jsonSafe(input, true)) throw new Error('canvas_schema_rejected');
  const session = descriptor.sessionRequired;
  tools.push({ name: descriptor.name, description: descriptor.description, access: descriptor.annotations.readOnlyHint ? 'read' : 'write', enabled: true,
   inputSchema: { type: 'object', additionalProperties: false, required: session ? ['requestId', 'arguments', 'sessionId'] : ['requestId', 'arguments'],
    properties: { requestId: { type: 'string', minLength: 1, maxLength: 256, description: 'Unique per request. Replay a successful request only with its exact original body.' }, ...(session ? { sessionId: sessionIdInput } : {}), arguments: input } },
   mapping: { kind: 'http', method: 'POST', path: '/agent/v1', pathParams: {}, query: {},
    body: { requestId: { argument: 'requestId' }, ...(session ? { sessionId: { argument: 'sessionId' } } : {}), arguments: { argument: 'arguments' }, tool: { literal: descriptor.name }, actor: { literal: 'agent' } } } });
 }
 if (!tools.length) throw new Error('canvas_tools_rejected');
 return parsePublication({ version: 1, mode: 'http', endpoint, allowWrites: options.allowWrites, tools });
}
