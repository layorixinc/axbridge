---
title: Cloud agents
---

# Connecting cloud agents

A bridge is a standard MCP server over Streamable HTTP with OAuth 2.1 (authorization code + PKCE, resource indicators). Two hosted clients have been exercised end to end: **Claude web** (custom connectors) and **ChatGPT** (Plugins / custom MCP). Codex Cloud has not been verified.

## Values you need

Sign in at `https://<host>/auth/login`, then open `https://<host>/auth/access`. It shows the public **client IDs** for Claude and for OpenAI, and revoke/reset buttons. There is no client secret.

| Value | Where it comes from |
|---|---|
| MCP server URL | `https://<bridge>.<zone>/mcp` (or `https://<host>/b/<bridge>/mcp` without an app zone) |
| OAuth client ID | `/auth/access` (one for Claude, one for OpenAI) |
| Client secret | none (public client, PKCE) |
| Scopes | `bridge:access offline_access` |

The bridge must be **Published** on the host and its connector **ready**; otherwise the agent's connection test fails.

## Claude web

1. Settings → Connectors → **Add custom connector**.
2. Name it, paste the MCP server URL, open **Advanced OAuth settings**, paste the Claude client ID, leave the secret empty, add.
3. Claude redirects to the host's sign-in and consent page. Sign in with your owner (or member) account and approve.
4. In a chat, enable the connector and ask for a read; approve tool use when prompted.

## ChatGPT

1. Settings → Apps/Plugins → **Add custom MCP server** (developer mode).
2. Paste the MCP server URL, choose **OAuth**, paste the OpenAI client ID, leave the secret empty, disable OIDC discovery if offered, accept the consent notice, create.
3. Complete the sign-in and consent in the popup. The connector is then available in chats.

## Members

The owner can create **members** on `/owner` (email + initial password), each bound to one bridge. A member signs in with their own account during the OAuth flow and reaches only that bridge. Revoking a member ends their active sessions immediately. What a member may do inside the app is the app's decision; see [axcanvas](axcanvas) for how that applies to canvases.

## Revoking

On `/auth/access`, **Revoke Claude access** / **Revoke OpenAI hosted MCP access** invalidate that client's tokens; the agent gets an authentication error on its next call and must re-authorize. **Unpublish** on `/owner` stops all access to a bridge and ends in-flight calls.

## API keys

For clients that cannot run OAuth — ChatGPT custom MCP with the **API key** login method, MCP Inspector, scripts — the owner creates an **API key** on `/auth/access` (name, bridge scope: one bridge or all of yours, expiry 1–365 days or 0 for never, default 90). A key without expiry stays valid until you revoke it, so revoke it as soon as a client no longer needs it. The key is shown once as `axk_<id>.<secret>`; send it as `Authorization: Bearer axk_…` to the bridge URL. Keys carry `bridge:access` only (no management, no connector enrollment), are stored hashed, and **Revoke** on the same page ends active requests immediately. Members cannot create keys.

In Claude's connector dialog choose **로그인 방식: API 키**, paste the key, keep **Authorization: Bearer**. In ChatGPT's custom MCP form choose the API-key option and paste it.

## Headless use

`POST /owner/access-token` (owner session, same origin) issues a short-lived bearer token for scripts and MCP Inspector-style tools. It is separate from the hosted clients' grants and is not written anywhere by axbridge.
