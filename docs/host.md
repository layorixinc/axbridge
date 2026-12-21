---
title: Host setup
---

# Host setup

The host is the single process that owns your public address. It runs with `bunx @layorixinc/axbridge` on Windows, Linux and macOS (Bun 1.4.2+). Unattended service mode (`--install-service`, `--protect-unlock`) is Windows-only; on Linux/macOS run it in a terminal or under your own supervisor.

## Prerequisites

- A public HTTPS hostname that reaches this PC. The reference deployment uses Cloudflare Tunnel with two routes: the host origin (owner console and MCP) and a separate connector origin (for example `agxbridge.ai` and `connect.agxbridge.ai`) pointing at the host's listen port and control port respectively. axbridge does not configure DNS or the tunnel; keep that under your own control.
- Bun 1.4.2 or newer; `bunx @layorixinc/axbridge` fetches the package. frp 0.72.0 is downloaded once with your consent on the first interactive start (pinned SHA-256, GitHub release host only) into `~/.axbridge/native`.

## Public hostname (Cloudflare Tunnel)

axbridge never touches DNS, certificates or the tunnel; you set them up once and point two hostnames at two loopback ports on the host PC:

| Hostname | Points to | Serves |
|---|---|---|
| `axbridge.example.com` (your **public origin**) | `http://127.0.0.1:18080` (`listenPort`) | Owner console, OAuth, `/b/<name>/mcp` |
| `connect-axbridge.example.com` (the **connector origin**) | `http://127.0.0.1:17000` (`controlPort`) | The frp control channel the connectors dial over WebSocket |

The reference deployment is a Cloudflare Tunnel (free plan is enough):

1. Zero Trust dashboard → **Networks → Tunnels → Create a tunnel** (Cloudflared), name it, and install `cloudflared` on the host PC with the command the dashboard shows (it registers as a service and connects outbound; no inbound port).
2. In the tunnel's **Published application routes**, add the two hostnames above with service type **HTTP** and the loopback URLs from the table. Cloudflare creates the DNS records.
3. Leave WebSockets enabled (the default) — the connector origin needs them. Do not enable Cloudflare Access or any other login layer in front of the public origin: axbridge does its own authentication and OAuth metadata discovery must stay reachable.
4. Use the public origin in `host --init` exactly as `https://axbridge.example.com`; give the connector origin to people who connect (the wizard asks for both).

### App UI zone (optional)

To let people open a published app's **own web UI** (not just its MCP tools), give the host an app zone: answer the *App UI zone* question in `host --init` (or set `appHostSuffix` in `host.json`) and add one wildcard route `*.<zone>` → `http://127.0.0.1:18080` (plus explicit routes for the public and connector origins **above** it; Cloudflare matches the first rule). Each bridge then has one address: `https://<bridge>.<zone>/mcp` for agents (Claude, ChatGPT, MCP clients; the token audience stays the host resource, so existing registrations keep working, and the legacy `https://<origin>/b/<bridge>/mcp` form is still served) and `https://<bridge>.<zone>/` for people: the browser signs in on the public origin, is admitted when it is the owner or a member of that bridge, and the connector relays only to the loopback origin you approved in the wizard ("Also expose this app's own web UI"). The app must accept that hostname; for axcanvas set `AXCANVAS_PUBLIC_URL=https://<bridge>.<zone>`. Reserved names (`www`, `connect`, `app`, `api`, `auth`, …) can never be bridges.

Any other reverse proxy that terminates TLS for both hostnames, forwards to the two loopback ports and passes WebSocket upgrades (Caddy, nginx, a VPS with a reverse SSH tunnel) works the same way; the host only sees plain HTTP on loopback. Keep the two hostnames separate: the connector origin carries only the frp protocol and must not be the public origin.

Both hostnames must resolve to the host **before** the first `host` run: on startup the engine fetches OpenID discovery from the public origin and fails if the name does not resolve.

## Initialize

```sh
bunx @layorixinc/axbridge host --init
```

If `~/.axbridge/host.json` does not exist, the command asks for:

1. **Public HTTPS origin** – for example `https://agxbridge.ai` (origin only, no path).
2. **Bridge names** – comma separated; these become the first bridges. You can add more later from the console.
3. **Owner sign-in email**.

It writes `host.json` (listen port 18080, control port 17000, a pool of forward ports from 17001, state under `~/.axbridge/host-state`), asks once for consent to download frp if it is missing, then asks for a new vault passphrase and the owner's initial password, creates the state and exits with the next step printed. `--init` refuses to run on an already initialized state; remove the state deliberately to start over.

## Run

In a terminal (prompts for the vault passphrase, serves until `q` + Enter or Ctrl+C):

```sh
bunx @layorixinc/axbridge host
```

Unattended (Windows only), as a Scheduled Task at your logon:

```powershell
bunx @layorixinc/axbridge host --protect-unlock          # stores the passphrase machine-bound (DPAPI); interactive once
bunx @layorixinc/axbridge host --install-service logon   # registers and starts the task; no elevation needed
```

`--install-service startup` registers an at-startup task instead (needs an elevated console). `--uninstall-service` stops and removes the task and keeps your state. Foreground and task modes exclude each other: a second start is refused while one is running.

## Owner console

Open `https://<your host origin>/owner`, sign in with the owner email and password. From here you:

- create and delete bridges (**New bridge**, **Delete**) without restarting;
- **Publish** / **Unpublish** a bridge;
- **Issue token** – a one-use enrollment token for a connector (default 10 minutes);
- see connector readiness and how long each connector's access lasts, **Extend access**, revoke enrollments, create members, and revoke Claude/ChatGPT access.

Deleting a bridge revokes its enrollment and member access and retires the name permanently.
