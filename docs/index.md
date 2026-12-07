---
title: axbridge
---

# axbridge

axbridge publishes a web app or MCP server that runs on your own computer as an authenticated remote MCP service. Cloud agents such as Claude web and ChatGPT connect to a stable HTTPS address; your app keeps running where it is, with its own database, and nothing on your network is opened inbound.

| You want to | Read |
|---|---|
| Follow the whole flow with screenshots (axcanvas example) | [Step-by-step guide](guide) |
| Understand what axbridge does and does not do | [Overview](overview) |
| Run the host (the part that owns the public address) | [Host setup](host) |
| Connect an app on this or another PC | [Connect a local app](connect) |
| Import a server's tool manifest; expose axcanvas | [Tool manifests](axcanvas) |
| Let Claude web or ChatGPT use a bridge | [Cloud agents](clients) |
| Keep it running, renew, revoke, remove | [Operate](operate) |
| Know the limits before relying on it | [Limits](limits) |

## In one picture

```
Cloud agent  ──HTTPS──▶  Cloudflare  ──Tunnel──▶  axbridge host (your PC)
                                                      │
                                                      │ authenticated WSS (outbound from the app's PC)
                                                      ▼
                                              axbridge connector  ──HTTP──▶  your app on 127.0.0.1
```

Arrows show who opens each connection. The app's PC only ever connects outward.

## Status

axbridge is in development. It runs with `bunx @layorixinc/axbridge` (Bun) on Windows, Linux and macOS; the full public path was exercised on Windows and the basic host/setup lifecycle on Linux and macOS; see [Limits](limits) for what has not been verified. The source and evidence live in the [axbridge repository](https://github.com/layorixinc/axbridge); the example application is [axcanvas](https://github.com/layorixinc/axcanvas).
