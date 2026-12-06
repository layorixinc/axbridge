---
title: Operate
---

# Operating a bridge

## What keeps running

- The **host** process (terminal or Scheduled Task) on the host PC.
- The **connector** process (`axbridge.exe setup` left running, with the profile started) on the app's PC.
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
| Replace the connector | Revoke the enrollment on `/owner`, issue a new token, enroll again |
| Remove the connector profile | Revoke on the host first, then **Remove local profile** in the wizard |
| Delete a bridge | **Delete** on `/owner`; revokes everything and retires the name |

## Host service

```powershell
.\axbridge.exe host --install-service logon     # replaces an existing task; restarts it if it was running
.\axbridge.exe host --uninstall-service          # stops and removes the task; keeps state and vault
```

The task's supervisor restarts the host child after a crash with backoff and logs status to `<state>\service.log`. To run in a terminal instead, stop the task first; the two modes refuse to run at the same time.

## Where things are

| Item | Path (Windows) |
|---|---|
| Host configuration | `%USERPROFILE%\.axbridge\host.json` |
| Host state, vault, service log | `%USERPROFILE%\.axbridge\host-state\` |
| Connector profiles | `%USERPROFILE%\.axbridge\setup\` |

All vaults are encrypted with the passphrase you chose. There is no recovery if it is lost; re-initialize instead.
