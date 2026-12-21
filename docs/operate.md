---
title: Operate
---

# Operating a bridge

## What keeps running

- The **host** process (terminal or Scheduled Task) on the host PC.
- The **connector** process (`bunx @layorixinc/axbridge setup` left running, with the profile started) on the app's PC.
- Your **app**.
- Your tunnel (for example Cloudflare Tunnel's own service).

If any of these stops, the bridge is unavailable until it is back; axbridge does not provide always-on hosting.

## Renewal

Connector credentials renew automatically on a schedule. The host admits the renewed connection before the old one stops, so an agent's calls continue across renewals (measured: zero gaps over hundreds of one-second probes, long streaming calls finishing on the old generation). Three forward ports per bridge are reserved on the host for this.

## Recovery

If the connector loses its transport (host restart, tunnel hiccup, network), it retries with bounded backoff (2/4/8/16/30 s, five attempts) and then stops with a visible failure. It never replays an in-flight write. A call that was cut mid-way returns an error to the agent; the agent should read the current state before retrying.

Status is visible per profile in the wizard (`ready · generation N`, `reconnecting`, `failed · <reason>`) and per bridge on `/owner`.

## Stopping access

| To | Do |
|---|---|
| Pause one agent | Revoke that client on `/auth/access` |
| Pause a member | Revoke the member on `/owner` |
| Stop a bridge entirely | **Unpublish** on `/owner` (in-flight calls end; connector sees `authorization_denied`) |
| Keep a connector running | Connector access lasts `identity.connectorGrantDays` (default 90 days, `0` = no end). The console shows **Connector access until** and marks the last 7 days; **Extend access** restarts the period without touching the app PC. If it already ended, extend, then start the profile again |
| Replace the connector | Revoke the enrollment on `/owner`, issue a new token, enroll again |
| Remove the connector profile | Revoke on the host first, then **Remove local profile** in the wizard |
| Delete a bridge | **Delete** on `/owner`; revokes everything and retires the name |

## Host service

```powershell
bunx @layorixinc/axbridge host --install-service logon     # replaces an existing task; restarts it if it was running
bunx @layorixinc/axbridge host --uninstall-service          # stops and removes the task; keeps state and vault
```

The task's supervisor restarts the host child after a crash with backoff and logs status to `<state>\service.log`. To run in a terminal instead, stop the task first; the two modes refuse to run at the same time.

## Console diagnostics

Both `bunx @layorixinc/axbridge host` and `bunx @layorixinc/axbridge setup` print one JSON object per line to standard output. Lines carry an `event`, a `role` and bounded fields (bridge, generation, HTTP status, reason or code, request id); they never contain tokens, request bodies or credentials. Useful events:

| Where | Event | Meaning |
|---|---|---|
| host | `listening`, `stopping`, `stopped` | Process lifecycle |
| host | `control_ok` / `control_rejected` | A connector control request (`/bindings/reserve`, `status`, `withdraw`) with `status` and `reason`, e.g. `bridge_unpublished`, `credential_expired`, `connector_replaced`, `invalid_control_body` |
| host | `route_rejected` | A public `/b/<bridge>/mcp` request refused before reaching the connector, e.g. `bridge_unknown`, `connector_not_bound`, `binding_stale` |
| host | `request_rejected` | Refused by the bridge proxy, e.g. `unauthorized`, `credential_revoked`, `origin_mismatch`, `too_many_concurrent` |
| host | `binding_withdrawn`, `binding_invalidated`, `heartbeat_denied` | Native binding lifecycle |
| setup | `setup_ready` | Wizard origin and launcher file |
| setup | `profile_connecting` … `profile_ready`, `profile_reconnecting`, `profile_failed` | Connector lifecycle per profile; failures include `code`, `phase` and the host's `httpStatus` |
| setup | `setup_request_failed` | A wizard API call that failed, with `path`, `status` and `code` |

When a profile shows `failed · control_rejected`, pair the setup line (which phase, which host status) with the host's `control_rejected` line (why) to find the cause.

## Where things are

| Item | Path (`~` is `%USERPROFILE%` on Windows, `$HOME` elsewhere) |
|---|---|
| Host configuration | `~/.axbridge/host.json` |
| Host state, vault, service log | `~/.axbridge/host-state/` |
| Connector profiles | `~/.axbridge/setup/` |
| Downloaded frp engines and their LICENSE | `~/.axbridge/native/frp-0.72.0/` (delete it to be asked again) |

All vaults are encrypted with the passphrase you chose. There is no recovery if it is lost; re-initialize instead.
