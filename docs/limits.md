---
title: Limits
---

# Limits

Honest boundaries as of the current build. Items marked *not verified* may work but have not been exercised.

## Platform

- Windows 10+ x64 only for the packaged executable. The host service uses Task Scheduler; the connector wizard uses the Windows console for hidden prompts.
- macOS/Linux: *not verified*. Source runs under Bun but no acceptance has been done.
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
