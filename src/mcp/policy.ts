import * as z from 'zod/v4';

export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };
const forbidden = new Set(['__proto__', 'prototype', 'constructor']);
export const identifier = z.string().regex(/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/).refine(value => !forbidden.has(value));
/** maxValues bounds operator-supplied policy and schemas; upstream results are already byte-bounded and pass a larger limit. */
export function jsonSafe(value: unknown, schema = false, maxValues = 4096): boolean {
  const pending: Array<{ value: unknown; depth: number }> = [{ value, depth: 0 }], seen = new Set<object>();
  let count = 0;
  while (pending.length) {
    const item = pending.pop()!; if (++count > maxValues || item.depth > 24) return false;
    const current = item.value;
    if (current === null || typeof current === 'boolean' || typeof current === 'string') continue;
    if (typeof current === 'number') { if (!Number.isFinite(current)) return false; continue; }
    if (!current || typeof current !== 'object' || seen.has(current)) return false;
    seen.add(current);
    if (Array.isArray(current)) { for (const value of current) pending.push({ value, depth: item.depth + 1 }); continue; }
    if (Object.getPrototypeOf(current) !== Object.prototype && Object.getPrototypeOf(current) !== null) return false;
    for (const [key, value] of Object.entries(current)) {
      if (forbidden.has(key) || (schema && key === '$ref' && (typeof value !== 'string' || !value.startsWith('#/')))) return false;
      // Avoid executable regex supplied by an untrusted upstream schema.
      if (schema && ['pattern', 'patternProperties', 'format'].includes(key)) return false;
      pending.push({ value, depth: item.depth + 1 });
    }
  }
  return true;
}
export function localEndpoint(value: string): boolean {
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) && ['127.0.0.1', '[::1]'].includes(url.hostname)
      && Boolean(url.port) && !url.username && !url.password && !url.search && !url.hash && value === url.href;
  } catch { return false; }
}
export const endpointSchema = z.string().max(2048).refine(localEndpoint);
export const objectSchema = z.custom<Record<string, JsonValue>>(value => Boolean(value && typeof value === 'object'
  && !Array.isArray(value) && (value as Record<string, unknown>).type === 'object' && jsonSafe(value, true)));
const valueSchema = z.custom<JsonValue>(value => jsonSafe(value));
const binding = z.union([z.object({ argument: identifier }).strict(), z.object({ literal: valueSchema }).strict()]);
const record = <T extends z.ZodType>(value: T) => z.record(identifier, value).refine(values => Object.keys(values).length <= 64);
export function safePath(path: string): boolean {
  if (!path.startsWith('/') || path.startsWith('//') || /[\\?#\u0000-\u0020]/.test(path)) return false;
  let decoded: string;
  try { decoded = decodeURIComponent(path); } catch { return false; }
  return !decoded.includes('%') && !decoded.startsWith('//') && !/[\\?#\u0000-\u0020]/.test(decoded)
    && !decoded.split('/').some(part => part === '.' || part === '..');
}
const mapping = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('mcp'), name: identifier }).strict(),
  z.object({ kind: z.literal('http'), method: z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']),
    path: z.string().min(1).max(2048).refine(safePath), pathParams: record(identifier), query: record(binding), body: record(binding) }).strict(),
]);
/** Principal IDs are host-assigned issuer-qualified identities (JSON tuples), never model-supplied labels. */
export const principalIdSchema = z.string().min(1).max(1024).refine(value => { try { const parsed = JSON.parse(value); return Array.isArray(parsed) && parsed.length === 2 && parsed.every(part => typeof part === 'string' && part.length > 0); } catch { return false; } });
export const UiMetaSchema = z.object({ resourceUri: z.string().regex(/^ui:\/\/[^\s]{1,512}$/), visibility: z.array(z.enum(['model', 'app'])).min(1).max(2).optional() }).strict();
export type UiMeta = z.infer<typeof UiMetaSchema>;
export const PublicationSchema = z.object({ version: z.literal(1), mode: z.enum(['mcp', 'http']), endpoint: endpointSchema,
  allowWrites: z.boolean(),
  /** No per-principal application context: which records a principal may use is the application's decision, informed by the forwarded principal header. */
  tools: z.array(z.object({ name: identifier, description: z.string().min(1).max(2048),
    access: z.enum(['read', 'write']), enabled: z.boolean(), inputSchema: objectSchema, outputSchema: objectSchema.optional(), mapping,
    /** MCP Apps view metadata the operator reviewed for this tool (copied from upstream discovery); the ui:// resource is forwarded only when some published tool references it. */
    ui: UiMetaSchema.optional() }).strict()).min(1).max(32),
}).strict().superRefine((policy, context) => {
  if (Buffer.byteLength(JSON.stringify(policy), 'utf8') > 49152 || new Set(policy.tools.map(tool => tool.name)).size !== policy.tools.length)
    context.addIssue({ code: 'custom', message: 'Publication capacity or duplicate name' });
  for (const tool of policy.tools) {
    const map = tool.mapping;
    if (map.kind !== policy.mode) { context.addIssue({ code: 'custom', message: 'Mapping mode mismatch' }); continue; }
    if (map.kind === 'http') {
      const placeholders = [...map.path.matchAll(/\{([A-Za-z_][A-Za-z0-9_.-]{0,63})\}/g)].map(match => match[1]!);
      const rest = map.path.replace(/\{[A-Za-z_][A-Za-z0-9_.-]{0,63}\}/g, '');
      if (/[{}]/.test(rest) || placeholders.some(name => !Object.hasOwn(map.pathParams, name))
        || Object.keys(map.pathParams).some(name => !placeholders.includes(name))
        || (['GET', 'HEAD'].includes(map.method) && Object.keys(map.body).length))
        context.addIssue({ code: 'custom', message: 'Invalid HTTP operation mapping' });
      const properties = tool.inputSchema.properties;
      const declared = properties && typeof properties === 'object' && !Array.isArray(properties) ? properties : {};
      const argumentsUsed = [...Object.values(map.pathParams), ...[...Object.values(map.query), ...Object.values(map.body)]
        .flatMap(value => 'argument' in value ? [value.argument] : [])];
      if (argumentsUsed.some(name => !Object.hasOwn(declared, name))) context.addIssue({ code: 'custom', message: 'Undeclared HTTP argument' });
    }
  }
});
export type Publication = z.infer<typeof PublicationSchema>;
export type PublicationTool = Publication['tools'][number];
export function parsePublication(value: unknown): Publication {
  const parsed = PublicationSchema.safeParse(value); if (!parsed.success) throw new Error('invalid_publication');
  return parsed.data;
}
