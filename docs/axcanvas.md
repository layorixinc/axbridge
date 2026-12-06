---
title: axcanvas
---

# Publishing axcanvas

axcanvas is the reference app. Its HTTP tool registry (`tools_list`) is imported through a reviewed adapter; no OpenAPI or manual mapping is needed.

## Settings

| Field | Value |
|---|---|
| Publication type | **axcanvas canvas (reviewed adapter)** |
| Exact local endpoint | The canvas **origin only**, e.g. `http://127.0.0.1:43821`. The adapter appends `/api` itself. |
| Upstream bearer credential | Leave empty |

Tick the endpoint approval, click **Import axcanvas tools**, then select tools in the table. A practical minimum for an agent that should read and write canvases:

- `session_list` (read) – lists every session with title, revision and canvasUrl; the agent needs this to find existing canvases
- `session_open` (write) – creates a session; required for agents that start new canvases
- `graph_read`, `feedback_read` (read)
- `graph_commit` (write)

Tick **Allow explicitly enabled write tools** before selecting write tools. Then enroll, save and **Start** as described in [Connect a local app](connect).

## Sessions

axbridge does not know or choose axcanvas sessions. Every session-bound tool takes a `sessionId` argument that the calling agent supplies; `session_list` enumerates existing sessions and `session_open` creates one. `tools_list` and `session_list` take no session. Whether a given sign-in may use a given session is axcanvas's decision, informed by the `x-axbridge-principal` header that axbridge forwards. axcanvas currently does not restrict sessions, so **everyone admitted to the bridge reaches every session on that canvas server, including creating new ones**. The wizard states this on screen.

If you need per-user canvases, that isolation belongs in axcanvas, keyed on the forwarded principal; it is not something axbridge emulates.

## Errors and conflicts

axcanvas's own error bodies pass through as structured tool errors. An agent that commits with a stale revision receives `REVISION_CONFLICT` with recovery instructions; an unknown session receives `SESSION_NOT_FOUND` with the hint to call `session_open`. Agents should reconcile rather than retry blindly; a successful request is replayed only with its exact original `requestId` and body.
