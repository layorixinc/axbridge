---
title: Limits
---

# Limits

Honest boundaries as of the current build. Items marked *not verified* may work but have not been exercised.

## Platform

- Runs with `bunx @layorixinc/axbridge` under Bun 1.4.2+ on Windows 10+, Linux (x64/arm64) and macOS (x64/arm64); frp is downloaded with consent for those five targets only.
- Windows carried the full public and hosted-client acceptance. Linux (Ubuntu x64): package install, consent download, `host --init`, a loopback `host` run and `setup` verified; the public path from a Linux host is *not verified*.
- macOS (arm64): package install, consent download, `host --init`, a loopback `host` run and `setup` verified; the public path from a macOS host is *not verified*.
- App UI through a bridge works for apps that accept their public hostname and use cookies/SSE/long-poll; WebSocket upgrades through the app relay are not supported yet. Opening the app inside the Claude/ChatGPT chat (MCP Apps) is designed, not implemented.
- Unattended service mode (`--protect-unlock`, `--install-service`) is Windows-only (Task Scheduler + DPAPI). This covers both `host` and `setup` (connector profiles). On Linux/macOS run them in a terminal or under your own supervisor; there is no systemd/launchd integration yet.
- Published: `@layorixinc/axbridge` 0.3.3 on npm (MIT, tag-driven trusted publishing with provenance); `bunx @layorixinc/axbridge --version` verified on Windows, Linux and macOS.
- Sleep/hibernate of the host PC, power loss, and clean reinstall on a fresh OS: *not verified*.

## Availability

- No always-on hosting. The bridge is as available as your PC, your app and your tunnel.
- One connector per bridge. A second enrollment replaces nothing until the first is revoked.
- A single reviewed tool call ends after 30 s without progress and 115 s in total.

## Security scope

- The host decides admission to a bridge; the app decides what an admitted principal may access. axcanvas does not restrict sessions today, so all admitted users share all canvases on that server.
- Only explicitly enabled tools are published. There is no OpenAPI import, no website scraping, no inference of write tools.
- Request bodies, schemas and responses are size-bounded; unsupported schema keywords fail closed.
- TLS terminates at your tunnel provider (Cloudflare in the reference deployment); traffic between the agent and your PC crosses that provider.

## Clients

- Verified: Claude web custom connectors, ChatGPT Plugins/custom MCP (OAuth, read and write).
- Observed client-side behavior: Claude may show an interrupted call as "still running" long after the server returned; sending a new message continues normally.
- Codex Cloud: *not verified*.

## Not provided

- Public signup, multi-tenant hosting, password reset by email.
- Database replication, backup or migration of the app.
- Automatic resumption of an idle agent conversation when the app submits something.
