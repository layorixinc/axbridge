---
title: Tool manifests and axcanvas
---

# Tool manifests (any local HTTP server)

A local server can describe its own HTTP tools in an **axbridge tool manifest**. The wizard imports it with every tool unchecked, validates it exactly like hand-written HTTP functions, and publishes what you enable. axbridge contains no code specific to any application; the manifest is the application's own description.

## Manifest format

```json
{
  "version": 1,
  "endpoint": "http://127.0.0.1:43821/api",
  "tools": [
    {
      "name": "graph_read",
      "description": "Read the canvas graph",
      "access": "read",
      "inputSchema": { "type": "object", "required": ["requestId", "sessionId", "arguments"],
        "properties": { "requestId": { "type": "string" }, "sessionId": { "type": "string" }, "arguments": { "type": "object", "properties": {}, "additionalProperties": false } },
        "additionalProperties": false },
      "http": { "method": "POST", "path": "/agent/v1", "pathParams": {}, "query": {},
        "body": { "requestId": { "argument": "requestId" }, "sessionId": { "argument": "sessionId" }, "arguments": { "argument": "arguments" }, "tool": { "literal": "graph_read" }, "actor": { "literal": "agent" } } }
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `endpoint` | Loopback base URL; every `http.path` is appended to it. Must share the manifest URL's origin. |
| `access` | `read` or `write`. Advisory: write tools stay locked until the operator allows writes. |
| `inputSchema` | JSON Schema (object) the agent fills in. `pattern`, `patternProperties`, `format` and `$ref` are refused. |
| `http.body` / `http.query` | Request fields bound either to an agent `argument` or to a fixed `literal`. |
| `http.pathParams` | Names used as `{placeholders}` in `path`, each bound to an argument. |

Rules at import: fetched over loopback without redirects, at most 256 KiB and 32 tools; `enabled` and `allowWrites` in the document are ignored (everything starts disabled); the result must pass the same publication schema as manual functions, so path escapes and nonlocal references fail closed.

## Importing

1. Publication type → **Tool manifest (local server)**.
2. Exact local endpoint → the server's loopback origin or endpoint (it is replaced by the manifest's `endpoint` on import).
3. Tool manifest URL → e.g. `http://127.0.0.1:43821/api/agent/v1/axbridge-manifest.json`.
4. Tick the endpoint approval → **Import tool manifest** → select tools in the table → enroll, save, **Start** as in [Connect a local app](connect).

## axcanvas

[axcanvas](https://github.com/layorixinc/axcanvas) (source: `github.com/layorixinc/axcanvas`) is the reference application. It serves its manifest at `GET /api/agent/v1/axbridge-manifest.json`, generated from its tool registry: one HTTP function per tool, with the agent envelope (`requestId`, `sessionId` where the tool needs a session, `arguments`, fixed `tool` and `actor: agent`). A practical minimum for an agent that should read and write canvases:

- `session_list` (read) – lists every session with title, revision and canvasUrl
- `session_open` (write) – creates a session
- `graph_read`, `feedback_read` (read)
- `graph_commit` (write)

### Sessions and scope

axbridge does not know or choose canvas sessions. Session-bound tools take a `sessionId` argument supplied by the agent; `session_list` enumerates existing sessions and `session_open` creates one. axcanvas does not restrict sessions by user, so **everyone admitted to the bridge reaches every session on that canvas server, including creating new ones**. The forwarded `x-axbridge-principal` header is available to the application if it ever wants to restrict; that is an axcanvas feature, not something axbridge emulates.

### Errors and conflicts

axcanvas's own error bodies pass through as structured tool errors: a stale `graph_commit` returns `REVISION_CONFLICT` with recovery instructions, an unknown session returns `SESSION_NOT_FOUND`. Agents should reconcile rather than retry blindly; a successful request is replayed only with its exact original `requestId` and body.

## Showing the app inside Claude and ChatGPT

When the wizard profile has **Also expose this app's own web UI** ticked and the host has an app zone (for example `agxbridge.ai`), the bridge adds a read-only `open_app_view` tool. Claude and ChatGPT render it as an MCP App: a small view page whose frame loads the app's public address (`https://<bridge>.<zone>/…`) with a one-time sign-in for the calling user. If the chat re-renders the view later (for example after reloading the conversation), it replays the same link: a still-valid app session in that chat continues to the app, otherwise the frame explains that the link expired and asks to open the view again. The view also shows **Open in a new tab**: it opens the plain app address (no grant, since the frame already spent it), which goes through the normal app sign-in on the host.

The app must allow the chat sandboxes to frame it. For axcanvas (0.2.0 or later, which also loads "Open in a new tab" from the chat and falls back to in-page layout when a Worker cannot start), set `AXCANVAS_FRAME_ANCESTORS` before starting it. The sandbox hosts depend on the MCP address; for `https://axcanvas.agxbridge.ai/mcp` they are:

```powershell
$env:AXCANVAS_PUBLIC_URL="https://axcanvas.agxbridge.ai"
$env:AXCANVAS_FRAME_ANCESTORS="https://55863aff8e70c00cfef88446f8fbb076.claudemcpcontent.com https://claude.ai https://55863aff8e70c00cfef88446f8fbb076-claudemcpcontent-com.web-sandbox.oaiusercontent.com https://chatgpt.com"
```

For another address, the Claude host is the first 32 hex characters of SHA-256 of the MCP URL plus `.claudemcpcontent.com`; ChatGPT uses the same name with dots replaced by dashes plus `.web-sandbox.oaiusercontent.com`. Without the variable axcanvas keeps `frame-ancestors 'none'` and only the new-tab link works.

The framed app runs as the user who called the tool: the same admission as the browser (owner or member of that bridge), with a cookie scoped to the app host. Anyone who can call `open_app_view` can use the app's own UI, including writes the app permits, so expose it only on bridges whose users should have that UI.
