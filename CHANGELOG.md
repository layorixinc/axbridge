# Changelog

All notable changes to `@layorixinc/axbridge`. Versions are published to npm from matching `v*` tags with provenance.

## Unreleased

- The host no longer stops accepting connectors after running for many hours. Each connector renewal opened a new tunnel login that was never cleaned up; after about 60 (around 10 hours at the default 10-minute token lifetime) every login was refused and the connector exited with `native_exited`. Logins whose credential expired more than a minute ago now free their slot.
- Large tool results are no longer refused as `upstream_result_rejected` just for containing more than 4,096 JSON values (axcanvas `feedback_read` with review snapshots hit this at ~7,000 values / 124 KB). Results stay bounded by the 1 MiB size limit and the depth/key checks.
- API keys can be created without expiry: **Expires in** `0` (or `ttlDays: 0`) means never; the access page shows "never" and revocation still ends the key immediately.
- Connector service mode on Windows: `setup --protect-unlock --profile <name>` stores a profile passphrase machine-bound, and `setup --install-service logon|startup` runs every protected profile from a Scheduled Task without the setup window. Failed profiles restart with backoff independently; `--uninstall-service` and `--unprotect-unlock` undo it.

## 0.3.3 — 2026-12-21

- Connector access no longer ends after a fixed 24 hours (bridges went 503 one day after enrollment). New host setting `identity.connectorGrantDays`: default 90 days, `0` for no end until revoked.
- Owner console shows **Connector access until** for each enrollment, marks the last 7 days, and **Extend access** restarts the period; it also revives a connector whose access already ended, without re-enrolling.

## 0.3.2 — 2026-12-09

- In-chat app views survive a chat reload. Claude and ChatGPT replay the stored `open_app_view` result when they re-render a view; a still-valid app session in that chat now continues to the app instead of showing a blank frame. Without one, the frame explains that the link expired and asks to open the view again.

## 0.3.1 — 2026-12-08

- "Open in a new tab" in the in-chat view opens the plain app address (normal sign-in) instead of reusing the one-time link the view had already spent (which returned 403).
- First version published by the tag-driven trusted-publishing workflow.

## 0.3.0 — 2026-12-08

- `open_app_view`: when a profile exposes the app's own web UI, Claude and ChatGPT can show the app inside the chat as an MCP App (one-time sign-in for the calling user, link fallback when the chat cannot embed it).
- MCP Apps metadata and `ui://` resources of reviewed tools pass through to the chat.
- App hosts answer root OAuth discovery as JSON, so Claude's connector dialog detects the login method on `<bridge>.<zone>/mcp`.
- Correct sandbox origins for Claude and ChatGPT views (see the axcanvas guide for `AXCANVAS_FRAME_ANCESTORS`).

## 0.2.1 — 2026-12-08

- Unified bridge address `https://<bridge>.<zone>/mcp` beside the legacy `/b/<bridge>/mcp`.
- The connector can resume its frp run ID after a credential renewal; refused frp logins are reported with a bounded reason.
- A profile whose enrollment never completed can only be removed in the wizard, with an explicit message.

## 0.2.0 — 2026-12-08

- Each published app's own web UI at `https://<bridge>.<zone>` behind owner/member sign-in (app zone configured on the host).
- Distributed as a `bunx` package for Windows, Linux and macOS; frp 0.72.0 is downloaded once with consent and checked against pinned hashes. The standalone Windows executable is retired.
- Owner console: create and delete bridges without restarting, publish/unpublish, one-use connector enrollment tokens, members, API keys for clients without OAuth.
- Setup wizard: import a local server's tool manifest or existing MCP tools, choose tools in a table, gate write tools, see connector failure phase and host status.
- OAuth for Claude and ChatGPT custom connectors (authorization code + PKCE, pre-registered clients), including the MCP-spec root fallback endpoints.
- Overlapping connector renewal keeps public access during scheduled renewals; long tool calls keep progressing across renewals.
- Windows service mode (Scheduled Task with machine-bound unlock material) and an interactive `host --init`.
- Private state under `~/.axbridge` (`%USERPROFILE%\.axbridge` on Windows) in an encrypted vault and SQLite stores.

## 0.1.0 — 2026-12-07

- First npm publication (manual).

## Known limits (current release)

- Verified clients: Claude web and ChatGPT in Chrome. Not tested: Safari/iOS, Claude Desktop, mobile apps, Codex Cloud.
- Owner plus members on one host; not a multi-tenant service.
- Unattended service mode (host and connector) is Windows-only; on Linux and macOS both run in the foreground.
- In-chat view sessions are kept in host memory and end when the host restarts.
- No built-in backup of host state; losing the vault passphrase means initializing again.
- Anyone admitted to a bridge can use the published app's whole UI, including writes the app allows.

See [docs/limits.md](docs/limits.md) and the evidence in [ARCHITECTURE.md](ARCHITECTURE.md).
