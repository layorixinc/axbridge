---
title: Overview
---

# Overview

## Three roles

| Role | Runs on | Responsibility |
|---|---|---|
| **Host** | The PC that owns the public address (for example `https://agxbridge.ai`) | Owner sign-in, bridge management, OAuth for cloud agents, routing each bridge to its connector |
| **Connector** | The PC where the app runs (can be the host PC) | Opens an outbound, authenticated connection to the host and forwards approved calls to the app on `127.0.0.1` |
| **App** | Same PC as the connector | Your MCP server, HTTP API or axcanvas. Unchanged. |

A **bridge** is one published app. It has a name (`alpha`, `notes`, …), a public address `https://<name>.<zone>/mcp` (agents) and `https://<name>.<zone>/` (people) — or `https://<host>/b/<name>/mcp` without an app zone —, and exactly one enrolled connector at a time.

## What axbridge decides, and what it does not

- The host decides **who may enter a bridge**: the owner, and members the owner creates.
- The app decides **what that person may read or change**. axbridge forwards the signed-in identity to the app as a trusted `x-axbridge-principal` header and otherwise passes tool calls through as reviewed.
- axbridge does not replicate or back up your app's data, does not keep the app available when the PC sleeps or the connector stops, and does not turn an arbitrary website into tools. Only tools you explicitly enabled are published.

## Credentials

| Credential | Issued by | Used for |
|---|---|---|
| Owner password | You, at `host --init` | Signing in to the owner console |
| Vault passphrase (host) | You | Unlocking the host's encrypted state at start |
| One-use enrollment token | Owner console, per bridge | Enrolling one connector, once, within its TTL |
| Vault passphrase (connector) | You, in the setup wizard | Unlocking a saved connector profile |
| Agent access | OAuth (Claude, ChatGPT) or an owner access token | Calling a bridge's MCP tools |

Secrets are never accepted on the command line or in URLs. The wizard and the host prompt for them.

## What gets installed

Everything runs with `bunx @layorixinc/axbridge` under [Bun](https://bun.sh) 1.4.2+ (Windows, Linux, macOS). State lives under `~/.axbridge`. The tunnel engine, [frp](https://github.com/fatedier/frp) 0.72.0, is downloaded once after you confirm a prompt that shows the exact URL and pinned SHA-256; it is verified before extraction and kept under `~/.axbridge/native`. Nothing is written outside your home directory and nothing is downloaded without that confirmation.
