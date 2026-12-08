import { createHash } from 'node:crypto';
import * as z from 'zod/v4';

export const APP_VIEW_RESOURCE_URI = 'ui://axbridge/app-view.html';
export const APP_VIEW_TOOL = 'open_app_view';
export const UI_MIME = 'text/html;profile=mcp-app';

/** `<appHost> <grant>` as supplied by the host gateway on the trusted relay header; anything else is ignored. */
export function parseAppViewHeader(value: unknown): { appHost: string; grant: string } | undefined {
  if (typeof value !== 'string') return undefined;
  const match = /^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+) ([A-Za-z0-9_-]{16,256})$/.exec(value);
  return match ? { appHost: match[1]!, grant: match[2]! } : undefined;
}

export const AppViewArgumentsSchema = z.object({
  /** Local path (with optional query/fragment) inside the app, for example `/#<sessionId>`; defaults to the app root. */
  path: z.string().max(2048).optional(),
}).strict();

/** The app may only be opened at one of its own local paths; origins and protocol-relative forms are refused. */
export function appViewPath(value: string | undefined): string | null {
  const path = value ?? '/';
  return /^\/(?!\/)[^\s\\]*$/.test(path) ? path : null;
}

/** Claude's sandbox host for a server URL (first 32 hex of SHA-256 + .claudemcpcontent.com); the site's frame-ancestors must list it and https://claude.ai. */
export function claudeSandboxHost(serverUrl: string): string { return createHash('sha256').update(serverUrl, 'utf8').digest('hex').slice(0, 32) + '.claudemcpcontent.com'; }
/** ChatGPT sandboxes an app view under its declared ui.domain: dots become dashes beneath web-sandbox.oaiusercontent.com (observed live). */
export function chatgptSandboxHost(serverUrl: string): string { return claudeSandboxHost(serverUrl).replaceAll('.', '-') + '.web-sandbox.oaiusercontent.com'; }
/** Resource-level MCP Apps metadata for the shell: nested-frame origin, Claude's stable sandbox host as ui.domain. */
export function appViewResourceMeta(appHost: string) {
  return { ui: { csp: { frameDomains: ['https://' + appHost] }, domain: claudeSandboxHost('https://' + appHost + '/mcp'), prefersBorder: true } };
}
export function appViewUrl(appHost: string, grant: string, path: string): string {
  return `https://${appHost}/_axbridge/session?grant=${encodeURIComponent(grant)}&partitioned=1&next=${encodeURIComponent(path)}`;
}

/**
 * Shared shell rendered inside the chat sandbox: it reads the tool result (url) through the MCP Apps bridge and frames the
 * app host. The grant never appears in this resource; the host also offers an open-in-tab fallback when framing is blocked.
 */
export function appViewHtml(appHost: string): string {
  const origin = `https://${appHost}`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>App view</title>
<style>html,body{margin:0;height:100%;background:#111;color:#ddd;font:14px system-ui,sans-serif}iframe{border:0;width:100%;height:100%;display:block}#bar{display:flex;gap:12px;align-items:center;padding:8px 12px;background:#1b1b1b}#bar a,#bar button{color:#9cf;background:none;border:0;cursor:pointer;font:inherit;text-decoration:underline}#frame{position:absolute;inset:40px 0 0 0}</style></head>
<body><div id="bar"><span id="status">Connecting…</span><a id="open" target="_blank" rel="noopener" hidden>Open in a new tab</a></div><div id="frame"></div>
<script type="module">
const origin = ${JSON.stringify(origin)};
const status = document.getElementById('status'), open = document.getElementById('open'), frame = document.getElementById('frame');
let id = 0; const pending = new Map();
const send = (method, params) => new Promise(resolve => { const rid = ++id; pending.set(rid, resolve); parent.postMessage({ jsonrpc: '2.0', id: rid, method, params }, '*'); });
const notify = (method, params) => parent.postMessage({ jsonrpc: '2.0', method, params }, '*');
addEventListener('message', event => {
  const message = event.data; if (!message || message.jsonrpc !== '2.0') return;
  if (message.id !== undefined && pending.has(message.id)) { pending.get(message.id)(message.result ?? message.error); pending.delete(message.id); return; }
  if (message.method === 'ui/notifications/tool-result') render(message.params?.structuredContent);
});
let allowedFrames;
const frameAllowed = () => !Array.isArray(allowedFrames) || allowedFrames.some(entry => entry === origin || (entry.startsWith('https://*.') && origin.endsWith(entry.slice(9))));
function render(data) {
  const url = data && typeof data.url === 'string' && data.url.startsWith(origin + '/') ? data.url : null;
  const link = data && typeof data.openUrl === 'string' && data.openUrl.startsWith(origin + '/') ? data.openUrl : null;
  if (!url || !link) { status.textContent = 'The view did not receive an app address.'; return; }
  // The frame spends the one-time grant; the new tab opens the plain address and signs in normally.
  open.href = link; open.hidden = false;
  if (!frameAllowed()) { status.textContent = 'This chat does not allow embedding the app here; open it in a new tab.'; return; }
  const iframe = document.createElement('iframe'); iframe.src = url; iframe.allow = 'clipboard-write'; iframe.referrerPolicy = 'no-referrer';
  frame.replaceChildren(iframe); status.textContent = 'If the app does not appear, open it in a new tab.';
}
open.addEventListener('click', event => { event.preventDefault(); send('ui/open-link', { url: open.href }); });
const init = await send('ui/initialize', { protocolVersion: '2026-01-26', appCapabilities: { availableDisplayModes: ['inline', 'fullscreen'] }, appInfo: { name: 'axbridge-app-view', version: '1' } });
allowedFrames = init && init.hostCapabilities && init.hostCapabilities.sandbox && init.hostCapabilities.sandbox.csp ? init.hostCapabilities.sandbox.csp.frameDomains : undefined;
notify('ui/notifications/initialized', {});
</script></body></html>`;
}
