import { randomBytes, timingSafeEqual } from 'node:crypto';
import { Client, StreamableHTTPClientTransport, type CallToolResult, type Tool } from '@modelcontextprotocol/client';
import { McpServer, createMcpHandler, WebStandardStreamableHTTPServerTransport, isLegacyRequest, fromJsonSchema, type AuthInfo } from '@modelcontextprotocol/server';
import { APP_VIEW_RESOURCE_URI, APP_VIEW_TOOL, AppViewArgumentsSchema, appViewHtml, appViewPath, appViewResourceMeta, appViewUrl, parseAppViewHeader } from './app-view';
import { PublicationSchema, UiMetaSchema, parsePublication, jsonSafe, localEndpoint, type Publication, type PublicationTool, type JsonValue, type UiMeta } from './policy';
export { PublicationSchema, type Publication } from './policy';
export type DiscoveredTool = Pick<Tool, 'name' | 'description' | 'inputSchema' | 'outputSchema' | 'annotations'> & { ui?: UiMeta };
const UI_MIME = 'text/html;profile=mcp-app', MAX_UI_RESOURCE = 1024 * 1024;
/** Only the standard MCP Apps tool metadata is carried; every other upstream _meta key is dropped. */
/** Resource-level MCP Apps metadata (csp/permissions/domain/prefersBorder): the standard `ui` object only, bounded. */
function uiResourceMeta(meta: unknown): { ui: Record<string, unknown> } | undefined {
  const ui = meta && typeof meta === 'object' ? (meta as { ui?: unknown }).ui : undefined;
  if (!ui || typeof ui !== 'object' || Array.isArray(ui) || Buffer.byteLength(JSON.stringify(ui), 'utf8') > 8192) return undefined;
  return { ui: ui as Record<string, unknown> };
}
function uiMetaOf(meta: unknown): UiMeta | undefined {
  const candidate = meta && typeof meta === 'object' ? (meta as { ui?: unknown }).ui : undefined;
  const parsed = UiMetaSchema.safeParse(candidate); return parsed.success ? parsed.data : undefined;
}
const MAX_BODY = 65536, MAX_RESPONSE = 1024 * 1024, MAX_SESSIONS = 16;
const canonical = (value: unknown): string => JSON.stringify(value && typeof value === 'object'
  ? Array.isArray(value) ? value.map(item => JSON.parse(canonical(item))) : Object.fromEntries(Object.keys(value).sort().map(key => [key, JSON.parse(canonical((value as Record<string, unknown>)[key]))])) : value);
const errorResult = (code: string): CallToolResult => ({ isError: true, content: [{ type: 'text', text: code }] });
function credential(value?: string) {
  if (value !== undefined && (!value || value.length > 16384 || /[\u0000-\u0020\u007f]/.test(value))) throw new Error('invalid_upstream_credential');
}
function secretFree(value: unknown, token?: string) {
  const text = JSON.stringify(value);
  if (Buffer.byteLength(text, 'utf8') > MAX_RESPONSE) throw new Error('upstream_result_rejected');
  if (token) {
    const pending = [value];
    while (pending.length) {
      const next = pending.pop();
      if (typeof next === 'string' && next.includes(token)) throw new Error('upstream_result_rejected');
      if (next && typeof next === 'object') for (const [key, child] of Object.entries(next)) {
        if (key.includes(token)) throw new Error('upstream_result_rejected'); pending.push(child);
      }
    }
  }
}
async function limitedText(response: Response): Promise<string> {
  if (!response.body) return '';
  const parts: Uint8Array[] = [], reader = response.body.getReader(); let length = 0;
  try {
    for (;;) { const { done, value } = await reader.read(); if (done) break; length += value.length; if (length > MAX_RESPONSE) throw new Error('upstream_response_too_large'); parts.push(value); }
    return Buffer.concat(parts, length).toString('utf8');
  } finally { await reader.cancel().catch(() => {}); }
}
function boundFetch(endpoint: string, lifetime: AbortSignal) {
  return async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = typeof input === 'string' || input instanceof URL ? new URL(input) : new URL(input.url);
    if (url.href !== endpoint) throw new Error('unapproved_upstream_destination');
    const response = await fetch(input, { ...init, proxy: false, redirect: 'error', signal: AbortSignal.any([lifetime, ...(init?.signal ? [init.signal] : [])]) });
    if (!response.body) return response;
    const reader = response.body.getReader(); let length = 0;
    return new Response(new ReadableStream<Uint8Array>({ async pull(controller) {
      try { const { done, value } = await reader.read(); if (done) { controller.close(); return; }
        length += value.length; if (length > MAX_RESPONSE) { await reader.cancel(); throw new Error('upstream_response_too_large'); } controller.enqueue(value);
      } catch { controller.error(new Error('upstream_stream_failed')); }
    }, async cancel() { await reader.cancel().catch(() => {}); } }), { status: response.status, statusText: response.statusText, headers: response.headers });
  };
}
async function sourceClient(endpoint: string, signal: AbortSignal, bearerToken?: string) {
  if (!localEndpoint(endpoint)) throw new Error('invalid_local_endpoint'); credential(bearerToken);
  const lifetime = new AbortController(), combined = AbortSignal.any([signal, lifetime.signal]);
  const client = new Client({ name: 'axbridge-reviewed-upstream', version: '1.0.0' }, { listMaxPages: 4, versionNegotiation: { mode: 'auto' } });
  const transport = new StreamableHTTPClientTransport(new URL(endpoint), { fetch: boundFetch(endpoint, combined),
    requestInit: { redirect: 'error', ...(bearerToken ? { headers: { authorization: 'Bearer ' + bearerToken } } : {}) },
    reconnectionOptions: { maxRetries: 0, initialReconnectionDelay: 1000, maxReconnectionDelay: 1000, reconnectionDelayGrowFactor: 1 } });
  let closing: Promise<void> | undefined;
  const close = () => closing ??= (async () => {
    lifetime.abort(); await client.close();
  })();
  try { await client.connect(transport, { signal: combined, timeout: 10000 }); return { client, close }; }
  catch { await close(); throw new Error('upstream_connection_failed'); }
}
async function listing(client: Client, signal: AbortSignal, token?: string): Promise<DiscoveredTool[]> {
  const result = await client.listTools(undefined, { signal, timeout: 10000, cacheMode: 'bypass' });
  if (result.tools.length > 32 || new Set(result.tools.map(tool => tool.name)).size !== result.tools.length) throw new Error('upstream_tool_capacity');
  const tools = result.tools.map(tool => ({ name: tool.name, ...(tool.description ? { description: tool.description } : {}),
    inputSchema: tool.inputSchema, ...(tool.outputSchema ? { outputSchema: tool.outputSchema } : {}), ...(tool.annotations ? { annotations: tool.annotations } : {}),
    ...(uiMetaOf(tool._meta) ? { ui: uiMetaOf(tool._meta) } : {}) }));
  secretFree(tools, token); return tools;
}
export async function discoverTools(endpoint: string, signal: AbortSignal, bearerToken?: string): Promise<DiscoveredTool[]> {
  const bounded = AbortSignal.any([signal, AbortSignal.timeout(15000)]), source = await sourceClient(endpoint, bounded, bearerToken);
  try { return await listing(source.client, bounded, bearerToken); }
  catch { throw new Error('upstream_discovery_failed'); } finally { await source.close(); }
}
function checkTools(policy: Publication, tools: DiscoveredTool[]) {
  for (const tool of policy.tools) {
    if (!tool.enabled || (tool.access === 'write' && !policy.allowWrites) || tool.mapping.kind !== 'mcp') continue;
    const name = tool.mapping.name, original = tools.find(value => value.name === name);
    if (!original || canonical(original.inputSchema) !== canonical(tool.inputSchema)
      || canonical(original.outputSchema ?? null) !== canonical(tool.outputSchema ?? null)) throw new Error('upstream_schema_changed');
  }
}
function argumentValue(args: Record<string, unknown>, name: string) {
  if (!Object.hasOwn(args, name)) throw new Error('missing_mapped_argument');
  return args[name];
}
function requestFor(policy: Publication, tool: PublicationTool, args: Record<string, unknown>) {
  if (tool.mapping.kind !== 'http') throw new Error('invalid_http_mapping');
  const map = tool.mapping, target = new URL(policy.endpoint), prefix = target.pathname.replace(/\/$/, '');
  const path = map.path.replace(/\{([A-Za-z_][A-Za-z0-9_.-]{0,63})\}/g, (_match, key: string) => {
    const value = argumentValue(args, map.pathParams[key]!);
    if (!['string', 'number', 'boolean'].includes(typeof value)) throw new Error('invalid_path_argument');
    const text = String(value);
    if (!text || text === '.' || text === '..' || /[\\/\u0000-\u0020]/.test(text) || /%2e|%2f|%5c/i.test(text)) throw new Error('invalid_path_argument');
    return encodeURIComponent(text);
  });
  target.pathname = prefix + path;
  if (target.origin !== new URL(policy.endpoint).origin || !target.pathname.startsWith(prefix + '/')) throw new Error('http_path_escape');
  const bind = (binding: { argument: string } | { literal: JsonValue }) => 'argument' in binding ? argumentValue(args, binding.argument) : binding.literal;
  for (const [key, binding] of Object.entries(map.query)) {
    const value = bind(binding);
    if (value !== null && !['string', 'number', 'boolean'].includes(typeof value)) throw new Error('invalid_query_argument');
    target.searchParams.set(key, String(value));
  }
  const body = Object.fromEntries(Object.entries(map.body).map(([key, binding]) => [key, bind(binding)]));
  return { target, method: map.method, body: ['GET', 'HEAD'].includes(map.method) ? undefined : JSON.stringify(body) };
}
/** The authenticated principal (host-assigned identity) is forwarded only as the trusted header; the application decides what that principal may read or modify. */
async function httpCall(policy: Publication, tool: PublicationTool, args: Record<string, unknown>, signal: AbortSignal, token?: string, principalId?: string): Promise<CallToolResult> {
  let request: ReturnType<typeof requestFor>;
  try { request = requestFor(policy, tool, args); } // Invalid destination/binding is rejected before fetch.
  catch { return errorResult('invalid_tool_arguments'); }
  try {
    const response = await fetch(request.target, { method: request.method, body: request.body, redirect: 'error', proxy: false, signal,
      headers: { accept: 'application/json, text/plain', ...(request.body ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: 'Bearer ' + token } : {}), ...(principalId ? { 'x-axbridge-principal': principalId } : {}) } });
    const text = await limitedText(response);
    let value: unknown = text;
    if (response.headers.get('content-type')?.split(';')[0]?.trim() === 'application/json') value = JSON.parse(text);
    // The body is already capped at MAX_RESPONSE bytes, which also caps its value count; depth and key checks still apply.
    if (!jsonSafe(value, false, MAX_RESPONSE)) return errorResult('upstream_result_rejected');
    const result: CallToolResult = { content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value) }], structuredContent: value,
      ...(response.ok ? {} : { isError: true }) };
    if (!response.ok && typeof value === 'string') return errorResult('upstream_http_' + response.status);
    secretFree(result, token); return result;
  } catch { if (signal.aborted) throw new Error('tool_call_cancelled'); return errorResult('upstream_request_failed'); }
}

export interface PublicationLimits { idleMs: number; totalMs: number }
/** Defaults sit inside the 120-second relay/gateway deadlines; progress resets the idle limit, never the total. */
const DEFAULT_LIMITS: PublicationLimits = { idleMs: 30000, totalMs: 115000 };
export async function openPublication(options: { policy: Publication; bearerToken?: string; signal: AbortSignal; limits?: PublicationLimits;
  /** Present when the operator approved exposing the app's own web UI: offers open_app_view, which frames the app host using the per-request grant the host gateway supplies. */
  appView?: { origin: string } }) {
  const policy = parsePublication(structuredClone(options.policy)); credential(options.bearerToken);
  const limits = options.limits ?? DEFAULT_LIMITS;
  if (!Number.isInteger(limits.idleMs) || !Number.isInteger(limits.totalMs) || limits.idleMs < 100 || limits.totalMs < limits.idleMs || limits.totalMs > 115000) throw new Error('invalid_publication_limits');
  if (options.signal.aborted) throw new Error('publication_stopped');
  // Validate reviewed schemas before admitting any remote client or native binding.
  for (const tool of policy.tools) { fromJsonSchema(tool.inputSchema); if (tool.outputSchema) fromJsonSchema(tool.outputSchema); }
  if (policy.mode === 'mcp') checkTools(policy, await discoverTools(policy.endpoint, options.signal, options.bearerToken));
  const lifetime = new AbortController(), signal = AbortSignal.any([options.signal, lifetime.signal]);
  const authorization = 'Bearer ' + randomBytes(32).toString('base64url');
  type Session = { server: McpServer; transport: WebStandardStreamableHTTPServerTransport; used: number; close(): Promise<void> };
  const sessions = new Map<string, Session>(), sources = new Set<Awaited<ReturnType<typeof sourceClient>>>(), pending = new Set<Promise<McpServer>>();
  /** Principal identity arrives only through the trusted relay header, never from MCP arguments or session IDs. */
  const principalOf = (authInfo?: { extra?: Record<string, unknown> }) => { const value = authInfo?.extra?.principalId; return typeof value === 'string' && value ? value : undefined; };
  const authFor = (request: Request): { authInfo: AuthInfo } | undefined => {
    const principalId = request.headers.get('x-axbridge-principal'), appView = parseAppViewHeader(request.headers.get('x-axbridge-app-view'));
    return principalId ? { authInfo: { token: 'axbridge-relay', clientId: 'axbridge-relay', scopes: [], extra: { principalId, ...(appView ? { appView } : {}) } } } : undefined;
  };
  const appViewOf = (authInfo?: { extra?: Record<string, unknown> }) => { const value = authInfo?.extra?.appView; return value && typeof value === 'object' ? value as { appHost: string; grant: string } : undefined; };
  const exchanges = new Set<AbortController>(); let closed = false;
  async function makeServer(requestSignal: AbortSignal, legacy: boolean) {
    const combined = AbortSignal.any([signal, requestSignal]); let upstream: Awaited<ReturnType<typeof sourceClient>> | undefined;
    if (policy.mode === 'mcp') {
      upstream = await sourceClient(policy.endpoint, combined, options.bearerToken); sources.add(upstream);
      try { checkTools(policy, await listing(upstream.client, combined, options.bearerToken)); }
      catch { sources.delete(upstream); await upstream.close(); throw new Error('upstream_schema_changed'); }
    }
    const server = new McpServer({ name: 'axbridge-reviewed-publication', version: '1.0.0' });
    if (upstream) {
      const source = upstream;
      server.server.onclose = () => { void source.close().finally(() => sources.delete(source)).catch(() => {}); };
    }
    for (const tool of policy.tools) {
      if (!tool.enabled || (tool.access === 'write' && !policy.allowWrites)) continue;
      server.registerTool(tool.name, { description: tool.description, inputSchema: fromJsonSchema<Record<string, unknown>>(tool.inputSchema),
        ...(tool.outputSchema ? { outputSchema: fromJsonSchema(tool.outputSchema) } : {}), annotations: { readOnlyHint: tool.access === 'read' },
        ...(tool.ui ? { _meta: { ui: tool.ui } } : {}) },
      async (args, context) => {
        if (closed || !tool.enabled || (tool.access === 'write' && !policy.allowWrites)) return errorResult('tool_forbidden');
        const callSignal = AbortSignal.any([signal, context.mcpReq.signal, AbortSignal.timeout(limits.totalMs)]);
        if (tool.mapping.kind === 'http') return httpCall(policy, tool, args, callSignal, options.bearerToken, principalOf(context.http?.authInfo));
        try {
          if (!upstream) return errorResult('upstream_unavailable');
          if (legacy) checkTools(policy, await listing(upstream.client, callSignal, options.bearerToken));
          const progressToken = context.mcpReq._meta?.progressToken;
          const result = await upstream.client.callTool({ name: tool.mapping.name, arguments: args }, { signal: callSignal, timeout: limits.idleMs, resetTimeoutOnProgress: true, maxTotalTimeout: limits.totalMs,
            onprogress: async progress => {
              if (progressToken === undefined) return;
              try { secretFree(progress, options.bearerToken); await context.mcpReq.notify({ method: 'notifications/progress', params: { ...progress, progressToken } }); }
              catch { /* Invalid progress cannot disclose upstream credentials. */ }
            } });
          secretFree(result, options.bearerToken); return result;
        } catch { if (callSignal.aborted) throw new Error('tool_call_cancelled'); return errorResult('upstream_call_failed_or_schema_changed'); }
      });
    }
    if (options.appView) {
      // The app's own UI inside the chat: the host mints a short-lived grant for the calling principal per request; this process only shapes the URL.
      server.registerTool(APP_VIEW_TOOL, { description: 'Open the application\'s own interactive interface inside the chat (or in a new tab). Use it when the user wants to see or edit the application visually; pass an in-app path such as /#<sessionId> to open a specific view.',
        inputSchema: AppViewArgumentsSchema, annotations: { readOnlyHint: true }, _meta: { ui: { resourceUri: APP_VIEW_RESOURCE_URI, visibility: ['model', 'app'] } } },
      async (args, context) => {
        const view = appViewOf(context.http?.authInfo), path = appViewPath(args.path);
        if (!view) return errorResult('app_view_unavailable');
        if (path === null) return errorResult('invalid_app_path');
        // url: one-time grant the in-chat frame redeems; openUrl: plain app address for a new tab (normal sign-in, never a spent grant).
        const url = appViewUrl(view.appHost, view.grant, path), openUrl = `https://${view.appHost}${path}`;
        return { content: [{ type: 'text', text: `Application view ready at ${openUrl} (the in-chat view signs the current user in once).` }], structuredContent: { url, openUrl, appHost: view.appHost }, _meta: { ui: { resourceUri: APP_VIEW_RESOURCE_URI } } };
      });
      server.registerResource(APP_VIEW_RESOURCE_URI, APP_VIEW_RESOURCE_URI, { mimeType: UI_MIME }, async (_target, context) => {
        const view = appViewOf(context.http?.authInfo);
        if (!view) throw new Error('app_view_unavailable');
        return { contents: [{ uri: APP_VIEW_RESOURCE_URI, mimeType: UI_MIME, text: appViewHtml(view.appHost), _meta: appViewResourceMeta(view.appHost) }] };
      });
    }
    // MCP App views: exactly the ui:// resources that a published, enabled tool references are readable; nothing else upstream is listed or read.
    const views = new Set(policy.tools.filter(tool => tool.enabled && (tool.access !== 'write' || policy.allowWrites) && tool.ui).map(tool => tool.ui!.resourceUri));
    if (upstream && views.size) {
      const source = upstream;
      for (const uri of views) server.registerResource(uri, uri, { mimeType: UI_MIME }, async (target, context) => {
        const callSignal = AbortSignal.any([signal, context.mcpReq.signal, AbortSignal.timeout(limits.idleMs)]);
        const read = await source.client.readResource({ uri: target.href }, { signal: callSignal, timeout: limits.idleMs });
        const contents = read.contents.filter(content => content.uri === target.href && content.mimeType === UI_MIME && typeof (content as { text?: unknown }).text === 'string');
        if (contents.length !== 1 || Buffer.byteLength((contents[0] as { text: string }).text, 'utf8') > MAX_UI_RESOURCE) throw new Error('ui_resource_rejected');
        const content = contents[0] as { uri: string; mimeType: string; text: string; _meta?: unknown };
        const result = { contents: [{ uri: content.uri, mimeType: UI_MIME, text: content.text, ...(uiResourceMeta(content._meta) ? { _meta: uiResourceMeta(content._meta) } : {}) }] };
        secretFree(result, options.bearerToken); return result;
      });
    }
    return server;
  }
  function factory(requestSignal: AbortSignal, legacy: boolean) {
    const promise = makeServer(requestSignal, legacy); pending.add(promise);
    void promise.finally(() => pending.delete(promise)).catch(() => {}); return promise;
  }
  const modern = createMcpHandler(context => factory(context.requestInfo?.signal ?? signal, false), { legacy: 'reject', maxRequestBodySize: MAX_BODY });
  let origin = '';
  const listener = Bun.serve({ hostname: '127.0.0.1', port: 0, idleTimeout: 40, maxRequestBodySize: MAX_BODY, async fetch(request) {
    const url = new URL(request.url);
    if (request.headers.get('host') !== new URL(origin).host || url.origin !== origin || url.pathname !== '/mcp' || url.search) return new Response(null, { status: 404 });
    const supplied = request.headers.get('authorization') ?? '';
    if (supplied.length !== authorization.length || !timingSafeEqual(Buffer.from(supplied), Buffer.from(authorization))) return new Response(null, { status: 401 });
    if (request.headers.has('origin') && request.headers.get('origin') !== origin) return new Response(null, { status: 403 });
    if (closed || exchanges.size >= 16) return new Response(null, { status: closed ? 503 : 429 });
    const exchange = new AbortController(); exchanges.add(exchange);
    const combined = AbortSignal.any([signal, request.signal, exchange.signal, AbortSignal.timeout(limits.totalMs + 5000)]);
    const forwarded = new Request(request, { signal: combined });
    let response: Response;
    try {
      if (await isLegacyRequest(forwarded, undefined, { maxRequestBodySize: MAX_BODY })) {
        const id = request.headers.get('mcp-session-id'); let session = id ? sessions.get(id) : undefined;
        if (!session) {
          if (id || request.method !== 'POST') return new Response(null, { status: 404 });
          if (sessions.size >= MAX_SESSIONS) return new Response(null, { status: 429 });
          const server = await factory(signal, true);
          const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: () => crypto.randomUUID(), maxRequestBodySize: MAX_BODY,
            onsessioninitialized: sessionId => { sessions.set(sessionId, session!); },
            onsessionclosed: async sessionId => { const previous = sessions.get(sessionId); sessions.delete(sessionId); await previous?.close(); } });
          let stopping: Promise<void> | undefined;
          session = { server, transport, used: Date.now(), close: () => stopping ??= server.close() };
          await server.connect(transport);
          response = await transport.handleRequest(forwarded, authFor(request));
          if (!transport.sessionId) await session.close();
        } else { session.used = Date.now(); response = await session.transport.handleRequest(forwarded, authFor(request)); }
      } else response = await modern.fetch(forwarded, authFor(request));
      if (!response.body) return response;
      const reader = response.body.getReader();
      return new Response(new ReadableStream<Uint8Array>({ async pull(controller) {
        try { const item = await reader.read(); if (item.done) { exchanges.delete(exchange); controller.close(); } else controller.enqueue(item.value); }
        catch { exchanges.delete(exchange); controller.error(new Error('publication_stream_closed')); }
      }, async cancel() { exchange.abort(); exchanges.delete(exchange); await reader.cancel().catch(() => {}); } }), { status: response.status, headers: response.headers });
    } catch { return new Response(null, { status: combined.aborted ? 499 : 502 }); }
    finally { if (!response!?.body) exchanges.delete(exchange); }
  } });
  origin = listener.url.origin;
  const sweep = setInterval(() => { for (const [id, session] of sessions) if (Date.now() - session.used > 300000) {
    sessions.delete(id); void session.close().catch(() => {});
  } }, 30000); sweep.unref();
  let closing: Promise<void> | undefined;
  function close() {
    return closing ??= (async () => {
      closed = true; lifetime.abort(); clearInterval(sweep); options.signal.removeEventListener('abort', aborted);
      for (const exchange of exchanges) exchange.abort();
      await modern.close(); await Promise.allSettled([...pending]);
      const results = await Promise.allSettled([...sessions.values()].map(session => session.close())); sessions.clear();
      const sourceResults = await Promise.allSettled([...sources].map(source => source.close())); sources.clear(); await listener.stop(true);
      if ([...results, ...sourceResults].some(result => result.status === 'rejected')) throw new Error('publication_cleanup_failed');
    })();
  }
  const aborted = () => { void close().catch(() => {}); };
  options.signal.addEventListener('abort', aborted, { once: true }); if (options.signal.aborted) aborted();
  return { endpoint: origin + '/mcp', authorization, close };
}

export async function testPublication(options: { policy: Publication; name: string; args: Record<string, unknown>; confirmWrite: boolean; bearerToken?: string; signal: AbortSignal }): Promise<CallToolResult> {
  const policy = parsePublication(options.policy), tool = policy.tools.find(value => value.name === options.name);
  if (!tool?.enabled || (tool.access === 'write' && (!policy.allowWrites || !options.confirmWrite))) throw new Error('tool_test_not_confirmed');
  // Validate before any HTTP side effect; malformed route values also fail before connecting.
  const schema = fromJsonSchema<Record<string, unknown>>(tool.inputSchema);
  const validation = await schema['~standard'].validate(options.args);
  if (validation.issues) throw new Error('invalid_tool_arguments');
  if (tool.mapping.kind === 'http') requestFor(policy, tool, options.args);
  const publication = await openPublication({ policy, bearerToken: options.bearerToken, signal: options.signal });
  const client = new Client({ name: 'axbridge-local-tool-test', version: '1.0.0' }, { versionNegotiation: { mode: 'auto' } });
  try {
    await client.connect(new StreamableHTTPClientTransport(new URL(publication.endpoint), { requestInit: { headers: { authorization: publication.authorization }, redirect: 'error' }, reconnectionOptions: { maxRetries: 0, initialReconnectionDelay: 1000, maxReconnectionDelay: 1000, reconnectionDelayGrowFactor: 1 } }), { signal: options.signal, timeout: 10000 });
    return await client.callTool({ name: tool.name, arguments: options.args }, { signal: options.signal, timeout: 30000 });
  } finally { await client.close(); await publication.close(); }
}
