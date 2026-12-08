---
title: Connect a local app
---

# Connect a local app

Run this on the PC where the app runs. It can be the host PC or a different Windows PC; either way the PC only needs outbound HTTPS/WSS to the host.

## Open the wizard

```sh
bunx @layorixinc/axbridge setup
```

The command writes a private, one-use bootstrap file and opens it in your browser; click **Open private setup**. The wizard talks only to the local setup process. Closing the browser tab does not stop anything; stopping the process (`q` + Enter or Ctrl+C) stops every running connector and locks the vaults.

If the host has an app zone, tick **Also expose this app's own web UI** to make the app itself reachable at `https://<bridge>.<zone>/` for signed-in owners and members; the owner console shows the link on the bridge card.

If **Enroll and save** fails (expired or already-used token, wrong host origin), the profile is shown as *enrollment never completed* with only a **Remove local profile** button: remove it and create a new profile. Issue the token last, right before Enroll; it is one-use and expires in 10 minutes.

Profiles are stored under `~/.axbridge/setup` (`%USERPROFILE%\.axbridge\setup` on Windows). If frp is not installed yet, the terminal first asks for consent to download it. `--directory <path>` chooses another private root; `--no-open` leaves the launcher file for you to open manually.

## Before you start

On the host's `/owner` page, create the bridge (if needed), **Publish** it and **Issue token**. Copy the token; it is valid once, for ten minutes by default. If it expires, revoke the pending enrollment on the host and issue a new one.

## New publication

| Field | Enter |
|---|---|
| Profile name | Any local label |
| axbridge host origin | The host's public origin, e.g. `https://agxbridge.ai` |
| Connector tunnel origin | The connector origin, e.g. `https://connect.agxbridge.ai` |
| Publication type | **Existing MCP server**, **HTTP API functions**, or **Tool manifest (local server)** |
| Exact local endpoint | A literal loopback address with a port, e.g. `http://127.0.0.1:5555/mcp`. For a manifest, the server's endpoint (replaced by the manifest's own on import). |
| Tool manifest URL | Manifest mode only: e.g. `http://127.0.0.1:43821/api/agent/v1/axbridge-manifest.json` (see [Tool manifests](axcanvas)) |
| Upstream bearer credential | Only if the local app requires one. It is used for discovery and cleared afterwards; enter it again when saving. |

Tick **I approve contacting this exact local endpoint**, then:

- **Discover MCP tools** (MCP server) or **Import tool manifest** (manifest) lists the app's tools in a table. **Every tool starts unchecked.**
- **Add HTTP function** (HTTP API) adds one operation at a time with its method, path beneath the endpoint, and argument bindings.

## Choosing tools

The table has one row per tool: a checkbox, the upstream name (expand it for the description and reviewed input schema), its **read**/**write** access, an editable public name, and **Test**.

- **Select read-only** enables every read tool. **Select all** enables everything that is currently eligible. **Clear** disables all. The header checkbox mirrors the eligible rows.
- Write tools stay locked (greyed, unchecked) until you tick **Allow explicitly enabled write tools**. Unticking it clears them again, so the table always shows exactly what will be published.
- **Test** calls one tool once through the local endpoint; a write test additionally needs **I explicitly authorize this one write test**. Nothing is retried automatically.

## Enroll and start

1. Tick **I reviewed this destination and enabled tools, and authorize publication**.
2. Paste the enrollment token, enter a new vault passphrase twice.
3. **Enroll and save** – the profile appears under **Saved profiles** as `registered`. The connector is not running yet.
4. Click **Start**. Within a few seconds the status becomes `ready · generation 1`. From then on the bridge address `https://<name>.<zone>/mcp` (or `https://<host>/b/<name>/mcp` without an app zone) serves the enabled tools.

The host, tunnel, endpoint and type of a saved profile cannot be changed; create a new profile instead. Editing the tool selection stops the publication and needs an explicit **Start** again.

## Saved profile actions

| Action | Effect |
|---|---|
| Start / Stop | Start or stop the connector for this profile |
| Lock | Forget the unlocked vault; **Unlock** asks for the passphrase again |
| Review / edit | Change tool selection, public names, write permission (revision checked) |
| Remove local profile | Deletes the local profile only. Revoke the enrollment on the host first; local removal does not revoke host credentials. |
