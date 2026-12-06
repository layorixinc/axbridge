import * as z from 'zod/v4';
import { localEndpoint, parsePublication, type Publication } from './policy';

const MAX_MANIFEST = 262144;
/** Document shape a local server publishes: the HTTP publication tools as the app knows them. Operator decisions (enabled, allowWrites) are never taken from it. */
const toolSchema = z.object({ name: z.unknown(), description: z.unknown(), access: z.unknown(), inputSchema: z.unknown(), outputSchema: z.unknown().optional(), http: z.unknown() }).loose();
const manifestSchema = z.object({ version: z.literal(1), endpoint: z.string().max(2048), tools: z.array(toolSchema).min(1).max(32) }).loose();

function loopbackDocumentUrl(value: string): URL {
  let url: URL;
  try { url = new URL(value); } catch { throw new Error('manifest_origin_rejected'); }
  if (!localEndpoint(url.origin + url.pathname) || url.search || url.hash || url.pathname === '/') throw new Error('manifest_origin_rejected');
  return url;
}

/** Fetch a tool manifest from a literal-loopback server and turn it into an all-disabled publication validated by the unchanged publication schema. */
export async function importToolManifest(manifestUrl: string, signal: AbortSignal): Promise<Publication> {
  const url = loopbackDocumentUrl(manifestUrl);
  let response: Response;
  try {
    response = await fetch(url, { method: 'GET', redirect: 'error', proxy: false, headers: { accept: 'application/json' }, signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]) });
  } catch { throw new Error('manifest_unavailable'); }
  if (!response.ok || response.headers.get('content-type')?.split(';')[0]?.trim() !== 'application/json') { await response.body?.cancel().catch(() => {}); throw new Error('manifest_unavailable'); }
  const reader = response.body?.getReader(), parts: Uint8Array[] = []; let length = 0;
  if (!reader) throw new Error('manifest_unavailable');
  try {
    for (;;) { const { value, done } = await reader.read(); if (done) break; length += value.length; if (length > MAX_MANIFEST) throw new Error('manifest_rejected'); parts.push(value); }
  } finally { await reader.cancel().catch(() => {}); }
  let document: unknown;
  try { document = JSON.parse(Buffer.concat(parts, length).toString('utf8')); } catch { throw new Error('manifest_rejected'); }
  const parsed = manifestSchema.safeParse(document);
  if (!parsed.success) throw new Error('manifest_rejected');
  let endpoint: URL;
  try { endpoint = new URL(parsed.data.endpoint); } catch { throw new Error('manifest_origin_rejected'); }
  if (endpoint.origin !== url.origin) throw new Error('manifest_origin_rejected');
  // Normalize into the operator-reviewed publication shape; every tool starts disabled and writes stay locked.
  const candidate = { version: 1, mode: 'http', endpoint: parsed.data.endpoint, allowWrites: false,
    tools: parsed.data.tools.map(tool => ({ name: tool.name, description: tool.description, access: tool.access, enabled: false, inputSchema: tool.inputSchema,
      ...(tool.outputSchema === undefined ? {} : { outputSchema: tool.outputSchema }),
      mapping: tool.http && typeof tool.http === 'object' && !Array.isArray(tool.http) ? { kind: 'http', ...(tool.http as Record<string, unknown>) } : tool.http })) };
  try { return parsePublication(candidate); } catch { throw new Error('manifest_rejected'); }
}
