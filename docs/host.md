---
title: Host setup
---

# Host setup

The host is the single process that owns your public address. It runs with `bunx @layorixinc/axbridge` on Windows, Linux and macOS (Bun 1.4.2+). Unattended service mode (`--install-service`, `--protect-unlock`) is Windows-only; on Linux/macOS run it in a terminal or under your own supervisor.

## Prerequisites

- A public HTTPS hostname that reaches this PC. The reference deployment uses Cloudflare Tunnel with two routes: the host origin (owner console and MCP) and a separate connector origin (for example `axbridge.axsdk.ai` and `connect-axbridge.axsdk.ai`) pointing at the host's listen port and control port respectively. axbridge does not configure DNS or the tunnel; keep that under your own control.
- Bun 1.4.2 or newer; `bunx @layorixinc/axbridge` fetches the package. frp 0.72.0 is downloaded once with your consent on the first interactive start (pinned SHA-256, GitHub release host only) into `~/.axbridge/native`.

## Initialize

```sh
bunx @layorixinc/axbridge host --init
```

If `~/.axbridge/host.json` does not exist, the command asks for:

1. **Public HTTPS origin** – for example `https://axbridge.axsdk.ai` (origin only, no path).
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
- see connector readiness, revoke enrollments, create members, and revoke Claude/ChatGPT access.

Deleting a bridge revokes its enrollment and member access and retires the name permanently.
