---
title: Step-by-step guide
---

# Step-by-step: publish axcanvas and use it from Claude and ChatGPT

This walkthrough goes from a fresh Windows PC to an agent calling your local app. The example app is **axcanvas** running at `http://127.0.0.1:43821`; any local server that serves a [tool manifest](axcanvas) works the same way. Screenshots show the real screens; token, key and ID values are masked or synthetic.

Everything runs on one Windows PC here. The host (public address) and the connector (next to the app) can also be on different PCs; the connector PC only needs outbound HTTPS.

## 0. What you need

| Item | Notes |
|---|---|
| Windows 10/11, Linux or macOS | [Bun](https://bun.sh) 1.4.2 or newer installed; the walkthrough screenshots are from Windows |
| `bunx @layorixinc/axbridge` | Runs the published package; the first interactive start asks for consent and downloads frp 0.72.0 (digest-verified) into `~/.axbridge/native` |
| A public HTTPS hostname routed to this PC | The reference setup uses Cloudflare Tunnel with two hostnames: `agxbridge.ai` → `127.0.0.1:18080` and `connect.agxbridge.ai` → `127.0.0.1:17000`. axbridge never changes DNS or the tunnel |
| axcanvas running | `http://127.0.0.1:43821` in this guide; source at [github.com/layorixinc/axcanvas](https://github.com/layorixinc/axcanvas) |

## 1. Initialize the host (once)

Open a terminal (PowerShell on Windows, any shell on Linux/macOS):

```powershell
bunx @layorixinc/axbridge host --init
```

Answer three questions (public origin, first bridge name, owner email). On the first run the terminal then shows the frp download (URL, pinned SHA-256, destination `~/.axbridge/native/frp-0.72.0`) and asks `Download now? [y/N]` – answer `y`. Finally type a **vault passphrase** (twice) and the **owner password**; secrets are not echoed.

![host --init prompts](images/term-host-init.png)

This writes `~/.axbridge/host.json` (`%USERPROFILE%\.axbridge\host.json` on Windows) with defaults (listen 18080, control 17000, 30 forward ports from 17001) and creates the encrypted state. `--init` refuses to run twice.

## 2. Run the host

```powershell
bunx @layorixinc/axbridge host
```

Enter the vault passphrase. The host prints one JSON line per event; `listening` means the public origin is served. Keep this window open (on Windows you can install it as a Scheduled Task instead; see [Operate](operate)).

![host running](images/term-host-run.png)

## 3. Sign in to the owner console

Open `https://<your origin>/auth/login` and sign in with the owner email and password from step 1.

![Sign in](images/host-login.png)

You land on **Owner access** (client IDs, API keys). Click **Manage bridges** to open the console.

![Owner console](images/owner-console.png)

## 4. Create and publish a bridge

A bridge is one published app. Under **New bridge**, type a name (lowercase letters, digits, hyphens) and click **Create bridge**. The public MCP URL is `https://<origin>/b/<name>/mcp`.

![New bridge](images/owner-new-bridge.png)

The new bridge starts **Unpublished**. Click **Publish <name>**; the badge changes to **Published · waiting** (waiting for a connector).

![Bridge created](images/owner-bridge-created.png)
![Bridge published](images/owner-bridge-published.png)

Click **Issue token for <name>**. Copy the one-use enrollment token; it is valid for 10 minutes and is never shown again. If it expires, revoke the pending enrollment on this page and issue a new one.

![Issue token](images/owner-issue-token.png)

## 5. Connect the app (the connector)

On the PC where axcanvas runs:

```powershell
bunx @layorixinc/axbridge setup
```

![setup running](images/term-setup.png)

Your browser opens the private setup page (if not, open the `launcherFile` printed in the console). Click **Open private setup**.

![Setup wizard](images/setup-empty.png)

Fill **New publication**:

| Field | Value for axcanvas |
|---|---|
| Profile name | `axcanvas` |
| axbridge host origin | `https://agxbridge.ai` |
| Connector tunnel origin | `https://connect.agxbridge.ai` |
| Publication type | **Tool manifest (local server)** |
| Exact local endpoint | `http://127.0.0.1:43821/api` |
| Tool manifest URL | `http://127.0.0.1:43821/api/agent/v1/axbridge-manifest.json` |

Tick **I approve contacting this exact local endpoint…** and click **Import tool manifest**.

![Manifest fields](images/setup-manifest-fields.png)

The app's tools appear in a table, all unchecked. Tick **Allow explicitly enabled write tools** if agents may write, then choose tools: **Select read-only**, **Select all**, or individual rows. A sensible axcanvas set is `session_list`, `session_open`, `graph_read`, `graph_commit`, `feedback_read`.

![Tool table](images/setup-tool-table.png)

Scroll down, tick **I reviewed this destination and enabled tools…**, paste the enrollment token, choose a vault passphrase for this profile (twice) and click **Enroll and save**.

![Enroll](images/setup-enroll.png)

The profile appears under **Saved profiles** as `registered`. Click **Start**; within seconds it shows `ready · generation 1`.

![Registered](images/setup-registered.png)
![Ready](images/setup-ready.png)

Back in the owner console the bridge badge is **Ready**.

![Bridge ready](images/owner-bridge-ready.png)

The bridge is now live at `https://axcanvas.agxbridge.ai/mcp` (agents) and `https://axcanvas.agxbridge.ai/` (people); the legacy form `https://axcanvas.agxbridge.ai/mcp` also works. Keep the `setup` window open (closing it stops the connector).

## 6. Connect Claude (web)

1. On **Owner access** (`https://<origin>/auth/access`) copy the **Claude** client ID.
2. In Claude: **플러그인 → 추가 → 커스텀 커넥터 추가**. Enter the bridge URL and click **계속**.

![Claude step 1](images/claude-add-step1.png)

3. On step 2: **로그인 방식 = OAuth**, **OAuth 클라이언트 = 직접 등록한 OAuth 클라이언트**, paste the client ID, leave the secret empty, click **추가**. (The "HTTP 404" note Claude shows while probing is harmless.)

![Claude step 2 (OAuth)](images/claude-add-step2-oauth.png)

4. Claude opens the axbridge consent page. Sign in if asked and click **Authorize**.

![Consent](images/consent-page.png)

5. The connector shows **연결됨** with the enabled tools.

![Connected](images/claude-connected.png)

6. In a chat, ask for a read, e.g. *"Use only the axbridge axcanvas connector: call session_list and list the titles."* Approve the tool call when Claude asks.

![Chat result](images/claude-chat-result.png)

Alternative without OAuth: choose **로그인 방식 = API 키** and paste an API key from step 8 (transport **Authorization: Bearer**).

![Claude step 2 (API key)](images/claude-add-step2-apikey.png)

## 7. Connect ChatGPT

In ChatGPT: **Plugins → Add → Add custom MCP server**. Name it, paste the bridge URL, keep **Authentication = OAuth**, open **Advanced OAuth settings**: registration method **User-Defined OAuth Client**, paste the **OpenAI** client ID from Owner access, leave the secret empty, token auth method **none**. Accept the risk notice and click **Create as a plugin**, then complete sign-in and consent in the popup.

![ChatGPT form](images/chatgpt-add-form.png)
![ChatGPT advanced OAuth](images/chatgpt-oauth-advanced.png)

ChatGPT discovers the authorize/token endpoints and the resource (`https://<origin>/mcp`) automatically from the bridge URL.

## 8. API keys (scripts, Inspector, API-key login)

On **Owner access → API keys**, enter a name, pick the bridge scope and expiry, click **Create API key** and copy the key immediately; it is shown once.

![API key created](images/access-api-key-created.png)

Use it as `Authorization: Bearer axk_…`. The table lists keys without secrets; **Revoke** ends active requests at once.

![API keys](images/access-api-keys.png)

## 9. Stop, revoke, remove

| To | Do |
|---|---|
| Pause an agent | Owner access → **Revoke Claude access** / **Revoke OpenAI hosted MCP access**, or revoke its API key |
| Take the bridge offline | Owner console → **Unpublish** |
| Stop the connector | Setup → **Stop** (or close the setup window) |
| Replace the connector | Owner console → **Revoke enrollment**, **Issue token**, then **Remove local profile** and enroll a new one |
| Delete the bridge | Owner console → **Delete**; the name is retired permanently |

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `profile_failed … control_rejected … phase renew … invalid_client` in the setup console | The host no longer has this connector's credentials (enrollment revoked or host re-initialized). Revoke, issue a new token, remove the local profile, enroll again |
| `host HTTP 410` when enrolling | Token expired (10 min). Revoke the pending enrollment and issue a new one |
| Bridge creation says "No free forward ports" | Each bridge reserves three ports from `forwardPorts` in `host.json`; add ports and restart the host |
| Claude shows "HTTP 404" in the add dialog | Claude probes the root `/authorize`; axbridge serves it. Continue with the pre-registered client ID |
| Agent gets 503 on the bridge URL | Connector not **ready** (setup closed, profile stopped, or the app is down) |
| Agent gets 401 | Token/key missing, expired or revoked; re-authorize or create a new key |

Both `host` and `setup` print JSON diagnostics to the console; see [Operate → Console diagnostics](operate#console-diagnostics) for the event list.
