# axbridge

**Publish a local web app or MCP server as an authenticated remote MCP service for Claude, ChatGPT and other agents — without opening inbound ports.**

[User guide](https://layorixinc.github.io/axbridge/) · [Step-by-step walkthrough with screenshots](https://layorixinc.github.io/axbridge/guide) · [Limits](https://layorixinc.github.io/axbridge/limits) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · [Architecture and evidence](ARCHITECTURE.md) · npm: [`@layorixinc/axbridge`](https://www.npmjs.com/package/@layorixinc/axbridge) · Example app: [axcanvas](https://github.com/layorixinc/axcanvas)

## What it does

```
Claude / ChatGPT ──HTTPS──▶ your public hostname ──Tunnel──▶ axbridge host (your PC)
                                                                 │ authenticated WSS, opened outbound by the app's PC
                                                                 ▼
                                                       axbridge connector ──HTTP──▶ your app on 127.0.0.1
```

- **Host**: owns the public address, owner sign-in, OAuth 2.1 (authorization code + PKCE, resource indicators) for cloud agents, per-bridge routing. Runs on the PC that has the public hostname.
- **Connector**: runs next to the app, opens an outbound connection to the host, forwards only the tools you explicitly enabled to one approved loopback endpoint. No port forwarding on the app's network.
- **Bridge**: one published app. With an **app zone** it has one address: `https://<name>.<zone>/mcp` for agents and `https://<name>.<zone>/` for people. Without a zone the MCP endpoint is `https://<host>/b/<name>/mcp` (still served beside the unified form). With an **app zone** (`appHostSuffix`, e.g. `agxbridge.ai` with a `*.agxbridge.ai` route to the host) the app's own web UI is also served at `https://<name>.<zone>/` to signed-in owners and members: the browser is sent to the public origin to sign in, returns with a one-time grant, and the connector relays only to the loopback origin you approved in the wizard.
- Works with any local MCP server (Streamable HTTP), plain HTTP APIs mapped tool-by-tool, or an app that serves a small [tool manifest](https://layorixinc.github.io/axbridge/axcanvas).

## Quick start

Requirements: [Bun](https://bun.sh) 1.4.2+, and a public HTTPS hostname routed to the host PC (the reference setup uses [Cloudflare Tunnel](https://layorixinc.github.io/axbridge/host#public-hostname-cloudflare-tunnel); any reverse proxy with WebSocket support works).

```sh
# 1. Host PC: initialize once (asks for origin, bridge names, owner email, then passphrase and owner password)
bunx @layorixinc/axbridge host --init
bunx @layorixinc/axbridge host            # serve; q + Enter stops

# 2. App PC (can be the same PC): guided wizard — paste the one-use token from https://<host>/owner
bunx @layorixinc/axbridge setup

# 3. Claude web / ChatGPT: add a custom connector at https://<name>.<zone>/mcp (or https://<host>/b/<name>/mcp) and sign in as the owner
```

The first interactive start asks for consent before downloading the tunnel engine ([frp](https://github.com/fatedier/frp) 0.72.0, pinned SHA-256, GitHub release host only) into `~/.axbridge/native`. Everything else lives under `~/.axbridge`; nothing is installed system-wide.

## Status (honest)

- Verified end to end on Windows with real Cloudflare Tunnel routes, a second PC, Claude web and ChatGPT (OAuth, read and write, revocation, connector loss and recovery). Linux and macOS: package install, consent download, host and wizard lifecycle verified; the public path from those hosts is not yet.
- Single operator: one owner account creates bridges and members. A multi-tenant service (self sign-up, per-tenant ownership) is designed but not implemented.
- Not provided: always-on hosting, database backup, password reset by e-mail, OpenAPI import, write tools inferred from a website. Full list: [Limits](https://layorixinc.github.io/axbridge/limits).

---

<details>
<summary><strong>Development history and verification evidence</strong> (long; the sections below record each slice, its proof and its limits)</summary>


## Module structure and contracts

User guide source: [docs/](docs/), published at https://layorixinc.github.io/axbridge/. See [ARCHITECTURE.md](ARCHITECTURE.md) for module contracts and gates. The Windows host embeds Better Auth/SQLite, owner initialization/sign-in, scoped bearer issuance, management/enrollment/MCP routing and owned native transport. It is distributed as the npm package `@layorixinc/axbridge` and runs with `bunx` (Bun 1.4.2+) on Windows, Linux and macOS; the standalone Windows executable was retired. frp 0.72.0 is downloaded once with consent on the first interactive start (pinned upstream SHA-256, GitHub release hosts only, verified before extraction) into `~/.axbridge/native`; a protected `asset` configuration override remains for offline use. Windows carried the full public/hosted-client acceptance; on Linux (ubuntu-dev, x64) the package install, interactive `host --init` with the consent download, a development-origin `host` run (discovery 200, owner redirect, frps owned by the POSIX guardian, clean q-stop with no orphan) and `setup --no-open` passed. Service mode (Task Scheduler/DPAPI) stays Windows-only. Actual public HTTPS/WSS and a separate Windows PC's connector/MCP passed isolated acceptance. Owner login/consent/client controls and code/PKCE/refresh/revocation are implemented. After bounded connector recovery, actual Claude web and ChatGPT Plugins completed OAuth and real MCP read/write/read against disposable data. The owner bridge-management console also has actual public HTTPS/browser and separate-PC connector/MCP-read acceptance. Temporary fixtures were removed; continuous deployment, Codex Cloud execution and public shipping-release acceptance are not claimed.

### Guided connector and MCP tools

Run `bunx @layorixinc/axbridge setup` (or without arguments) on the app's PC. It opens an owner-private, one-use bootstrap file in your browser; no token or passphrase belongs in a URL or command-line argument.

1. On the host's `/owner` page, create a bridge (**New bridge**, any unused name, no restart), publish it and issue its one-use enrollment token. Every bridge shares one hosted OAuth resource, `<publicOrigin>/mcp`; the per-bridge MCP URL stays `<publicOrigin>/b/<name>/mcp`. Hosted clients registered before this change referenced a per-bridge resource and need one re-authorization.
2. On the app's PC, enter the host/tunnel origins and the exact literal-loopback endpoint, for example `http://127.0.0.1:5555/mcp`.
3. Choose **Existing MCP server**, discover tools and explicitly enable/classify them. All discovered tools start unchecked. Alternatively choose **HTTP API functions** and add named operations with argument types, required flags and path/query/body/fixed-value bindings.
4. Test explicitly; write tests require both allow-writes and separate confirmation. Discovery never invokes tools. A credential used for discovery is cleared afterward; enter it again when saving if the source requires it.
5. Review publication consent, enter the invitation and new vault passphrase twice, then **Enroll and save**. **Start** is separate; **registered** does not mean **ready**.

Saved profiles support unlock, revision-checked editing, start, stop, lock and confirmed local removal. Policy changes stop active publication and remain stopped until Start. Host/tunnel/endpoint/mode cannot be changed on an existing profile. Local removal does **not** revoke host credentials: revoke the enrollment on the host first. A failed/uncertain enrollment remains visible for inspection; it is never silently retried.

The wizard requires no JSON manifest or filesystem-permission commands. Source development uses `bun src/main.ts setup` (optionally `--config <private-connector-asset-config>` for a custom engine). Storage defaults to `~/.axbridge/setup` (`%USERPROFILE%\.axbridge\setup` on Windows); local CLI `--directory <private-path>` chooses another root. `--no-open` leaves the private launcher file for manual opening. Stop the local setup process with `q`/Ctrl+C to stop connectors and lock vaults; closing only the browser tab does not stop the process. Restart requires explicit vault unlock.

HTTP operation paths are suffixes beneath the approved endpoint: endpoint `/api` plus mapping `/items/{id}` reaches `/api/items/{id}`. No redirect, external reference, arbitrary header or destination binding is permitted. Schema/response/body/tool-count limits are deliberate; unsupported schema keywords (`pattern`, `patternProperties`, `format`, nonlocal references) fail closed. This is explicit mapping, not OpenAPI import, website inference or an axcanvas-specific adapter.

Observed proof: actual Chromium configured both modes against disposable servers; real frps/frpc carried filtered MCP discovery/read and an HTTP-mapped write, policy narrowing, lock/unlock, renewal and terminal revocation/unpublish. A source-free, restricted-PATH copy of the new EXE bootstrapped its real browser wizard and completed one HTTP-to-MCP write. This slice did not repeat public/second-PC/hosted-client or fresh-OS acceptance. See [exact setup evidence](ARCHITECTURE.md#observed-guided-setup-acceptance).

Public second-PC acceptance (historical, with the since-retired standalone EXE: `bun scripts/verify-guided-public.ts --allow-public-test --executable dist/axbridge.exe --fixture dist/guided-public-app.exe --ssh user@host`, private stdin packet `{passphrase, ownerPassword}`): the same EXE ran as the public host behind the existing Cloudflare routes and as the setup process on the approved second Windows PC. The second PC used only its browser wizard (reached through an SSH-forwarded loopback port) with a one-use enrollment token from the public `/owner` page; no connector JSON, ACL or runtime installation was involved. Observed: default-unchecked discovery, Ready, actual public MCP read/write and HTTP-mapped read/write, invalid/unselected/write-disabled calls denied without upstream invocation, revision-2 narrowing closing active access, lock → wrong/correct unlock → restart, setup-process restart reopening profiles locked, scheduled renewal, enrollment revocation (`control_rejected`) and unpublish (`authorization_denied`, HTTP 410). Actual Claude web registered the public bridge with the owner OAuth client, listed only the narrowed read tool, read the second-PC nonce once and could not call the removed write tool; after revocation it reported HTTP 503 with no upstream call. Actual ChatGPT registered the HTTP-mapped bridge, completed OAuth, performed exactly one authorized write (one new commit, no duplicate) and its read during a renewal window failed with no upstream call.

Renewal gap, fixed: the host admits one successor binding per bridge while the confirmed predecessor keeps serving, promotes the successor atomically on confirmation, and the connector connects the successor before stopping the predecessor. Configure **three forward ports per bridge** (active, successor, one retiring generation that may still be draining a long call); with no spare port the connector falls back to the earlier stop-then-reconnect path. Measured after the change: loopback 240/240 and public second-PC 250/250 one-second probes returned 401 (authenticated route available) across three renewals each, with zero 503; actual Claude web registered without a pre-check failure and completed a read within seconds of generation 6→7. Earlier measurement before the change was 401×10 then 503×2 per minute.

Long tool calls: a reviewed publication now ends a call after 30 seconds **without progress** and after 115 seconds in total (inside the 120-second relay/gateway bounds); MCP progress notifications reset the idle limit. Retiring generations keep serving in-flight calls past their own credential expiry: the host grants a retiring binding 130 seconds of grace after expiry, admits the connector's newer credentials for that generation's native heartbeats, and credential rotation only revokes predecessors past that grace (owner revocation still clears every live credential). Observed with real frps/frpc and a 60-second connector TTL: a 90-second streaming tool started 1 second after Ready completed with 90/90 progress events while three scheduled renewals (generations 1→4) and the first generation's credential expiry passed underneath it. Before the fix the same call died at the first credential expiry.

### Unattended host operation (Windows only)

```powershell
bunx @layorixinc/axbridge host --protect-unlock             # uses ~\.axbridge\host.json; interactive once; stores the vault passphrase machine-bound (DPAPI LocalMachine + private entropy)
bunx @layorixinc/axbridge host --install-service logon      # Scheduled Task at your logon, Limited run level, no elevation
bunx @layorixinc/axbridge host --install-service startup    # AtStartup S4U task (runs without a logon); registration needs an elevated console
bunx @layorixinc/axbridge host --uninstall-service           # pass --config <path> to use another private file
```

The task runs `--service`: an in-process supervisor that starts the host child without any console input, relaunches it after an unexpected exit with 2/4/8/16/30-second backoff (reset after a minute of uptime), writes status events to the owner-private bounded `<state>\service.log`, and stops on the task's stop request. Task Scheduler's own restart setting does not relaunch a killed process, which is why the supervisor exists. The protected unlock file binds the passphrase to this machine, not against a same-machine administrator; delete `service-unlock.dpapi`/`.entropy` to return to interactive unlock. Cloudflare Tunnel keeps its own existing service. Observed on this PC: the logon-mode task started the supervisor and host detached from any terminal (session 1), a forced kill of the host child was followed by automatic restart with the route back in 23 seconds, and 197/197 ten-second probes succeeded over a 33-minute soak afterwards. Logoff, reboot, sleep/hibernate and the startup (S4U) mode were not exercised in this session.

Re-running on an existing installation: `host --init` refuses an already initialized state (`State already initialized at …; remove it deliberately to start over`) and never generates or overwrites an existing `host.json`; `--protect-unlock` replaces the previous unlock material; `--install-service` replaces the task definition and, if the task is running, stops it first and starts it again so the new executable and arguments take effect (`wasRunning`/`restarted` are reported); `--uninstall-service` stops and removes the task but keeps state, vault and unlock files; `setup` reopens the existing profile store (profiles stay locked until unlocked). Observed: a second `--init` was refused, and reinstalling over a running task replaced both supervisor and host processes with the route back afterwards.

Both `host` and `setup` print JSON-line diagnostics to stdout (control/route/request refusals with reasons, profile lifecycle with phase and host HTTP status, failed wizard calls); see docs/operate.md. No tokens, bodies or credentials are ever printed.

### Running in a terminal instead of the task

```powershell
bunx @layorixinc/axbridge host            # prompts for the vault passphrase (hidden), serves until you type q + Enter or press Ctrl+C
```

Foreground and service modes share one state directory and exclude each other: a second start, from a terminal or the task, is refused immediately with `An axbridge host is already running for <state>; stop it first` and leaves the running instance untouched. To switch from the task to a terminal, stop the task (`Stop-ScheduledTask` or `--uninstall-service`) and then start in the terminal; the reverse order applies the other way. A requested stop exits 0 after `stopping`/`stopped`/`stopped_by_request`; listeners close within about a second. Observed with the packaged EXE: start via piped stdin, serve, `q` stop in 0.8 s with exit 0 and closed ports; a second instance started during the first's own startup was refused and the first still reached ready and stopped cleanly; a terminal start while the task ran was refused, and after `--uninstall-service` the terminal start served and stopped cleanly. A console Ctrl+C is handled by the same input reader as `q`; killing the process from outside (SIGINT via another program) ends it without the `stopping` events but still releases the ports.

### API keys

Owner-issued bearer keys (`axk_<id>.<secret>`) for clients that cannot run OAuth. Created, listed and revoked on `/auth/access` (owner session, same origin) or via `POST/GET /owner/api-keys` and `POST /owner/api-keys/revoke`. A key is a `bridge:access` agent credential in the credential catalog (issuer `<origin>/keys`, bridge scope explicit or `*`, expiry ≤ 365 days, or none when `ttlDays` is 0: stored as the maximum Date and reported as `expiresAt: null`) with its SHA-256 beside it (schema v5); the authority authenticates `axk_` bearers in constant time before any JWT path, and revocation ends live leases through the same mechanism as OAuth grants. The secret is returned once and never logged.

### Tool manifests (replaces the axcanvas adapter)

A local HTTP server can publish an **axbridge tool manifest** (`{version:1, endpoint, tools:[{name, description, access, inputSchema, outputSchema?, http:{method, path, pathParams, query, body}}]}`) and the wizard's **Tool manifest (local server)** type imports it: fetched over loopback without redirects (manifest URL and `endpoint` must share one literal-loopback origin, 256 KiB, 32 tools), normalized with every tool disabled and writes locked, then validated by the unchanged publication schema. axbridge carries no application-specific adapter code any more; `src/adapters/axcanvas.ts` and `/api/adapt` were removed. [axcanvas](https://github.com/layorixinc/axcanvas) serves its manifest at `/api/agent/v1/axbridge-manifest.json` from its own registry. Verified end to end: the real wizard imported 19 tools from an isolated axcanvas, a mixed selection was enrolled to `ready · generation 1`, and a native MCP client listed, opened, committed and re-read a session through `/b/alpha/mcp`. See [docs/axcanvas.md](docs/axcanvas.md) for the format.

**Scope of access.** Every principal admitted to a bridge reaches every session the application exposes; the wizard states this. The authenticated principal is forwarded to the application only as the trusted `x-axbridge-principal` header (a caller-supplied header is discarded at the gateway), so an application that wants per-user session isolation implements it itself using that header. axcanvas has no such restriction today; that is an axcanvas feature, not something axbridge emulates.

**Members.** On the host's `/owner` page, create a member (email + initial password, bound to one reviewed bridge). Members sign in with their own account through the reviewed hosted clients (Claude, ChatGPT) and reach only that bridge; the owner console and token issuance stay owner-only. Revoking a member on the host ends their active hosted sessions immediately. Verified in isolation with native frps/frpc: a member completed the actual authorization-code + PKCE flow, consent for a bridge the member does not belong to returned 403, and revocation left the member's token unusable (401) while the owner's remained valid.

**Streams across renewal.** Replaced routes now drain: the gateway keeps a predecessor route's in-flight exchanges until they end or the predecessor binding is withdrawn, and the connector keeps serving the predecessor relay (`stop(graceMs, drainMs)`, bounded by the 125-second relay deadline and cut short by shutdown) before closing it. A real frps/frpc run with a 60-second connector TTL started a 25-second streaming tool call 5 seconds before renewal; the successor became ready mid-call, the predecessor entered drain, all 25 progress notifications arrived and the call completed, after which the predecessor stopped. Remaining limit: a single reviewed tool call is still capped at 30 seconds by the publication; longer tools need a progress-aware timeout, which is not implemented.

### Installing and running (bunx)

`@layorixinc/axbridge` is an npm package that runs under [Bun](https://bun.sh) 1.4.2 or newer on Windows 10+, Linux and macOS. Nothing else is installed system-wide; everything lives under `~/.axbridge` (`%USERPROFILE%\.axbridge` on Windows).

```sh
bunx @layorixinc/axbridge --version
bunx @layorixinc/axbridge --licenses
bunx @layorixinc/axbridge host --init                   # reads ~/.axbridge/host.json; if absent, asks for the public HTTPS origin, bridge names and owner email, writes it (listen 18080, control 17000, forward 17001+, state ~/.axbridge/host-state), then asks for the vault passphrase and owner password
bunx @layorixinc/axbridge host
bunx @layorixinc/axbridge setup                         # connector wizard on the app's PC
bunx @layorixinc/axbridge connector --init              # reads ~/.axbridge/connector.json (CLI alternative to the wizard)
```

**frp download with consent.** The tunnel engine (frp 0.72.0, Apache-2.0) is not bundled. The first interactive `host`, `connector` or `setup` start that finds it missing prints the exact URL, pinned SHA-256 and destination and asks `Download now? [y/N]`. The archive for the current platform (`win32-x64`, `linux-x64`, `linux-arm64`, `darwin-x64`, `darwin-arm64`; digests copied from the upstream `frp_sha256_checksums.txt`) is fetched from the fixed GitHub release URL with at most one redirect to a GitHub release host, capped at 64 MiB, verified against the pinned digest before extraction (`tar`; bsdtar reads the zip on Windows), and `frps`/`frpc` plus the archive LICENSE are written owner-only to `~/.axbridge/native/frp-0.72.0` with a manifest. Non-interactive starts (`--secrets-stdin`, service mode) never download; they fail closed with the instruction to start interactively once. A corrupt installed engine is refused, never silently replaced. The optional configuration `asset` (absolute `path`, `sha256`, `noticesPath`) overrides the download for offline or custom builds.

Platform notes: hidden prompts use raw TTY input on Linux/macOS and the Windows console reader on Windows; the engine is owned by a guardian (Bun script on POSIX, PowerShell Job Object on Windows) that terminates it and removes its artifacts if the axbridge process dies; every file the process creates is owner-only (umask 077 / Windows ACLs). Unattended service mode (`--protect-unlock`, `--install-service`) is Windows-only. Linux (Ubuntu x64) and macOS (arm64) passed the same basic lifecycle: package install, consent download, `host --init`, loopback `host` run (discovery 200, owner redirect, frps under the guardian, clean stop) and `setup`.

### Development CLI

Requires Bun 1.4.2+ (Windows PowerShell/.NET on Windows). No Java, external identity service or database server is required by the host. On Windows the containing job must permit the guardian's explicit breakaway; otherwise startup fails closed. No Cloudflare configuration or public deployment is created automatically.

```sh
bun run start --help
bun run start host --init                    # default ~/.axbridge/host.json
bun run start host
bun run start connector --init
bun run start connector --config D:/elsewhere/connector.json
```

Configuration and its parent directory must be owner-private and link-free. Strict schemas live in `src/config/launch.ts`; do not put credentials in configuration. Both roles require an absolute `stateDirectory`; an optional `asset` (absolute `path`/`noticesPath` plus the reviewed executable's SHA-256) overrides the consent-downloaded engine. The launcher verifies/caches the engine bytes before every start. `development:true` permits literal `127.0.0.1` HTTP only, never remote HTTP.

Host configuration additionally supplies `publicOrigin`, loopback `listenPort`, frp `controlPort`, a `forwardPorts` pool (three loopback ports are reserved per bridge at creation; at least three), route `limits`, `maxBridges` (default 32), an optional legacy `ownerBridgeIds` seed (names created as owner bridges once if absent; bridges are otherwise managed in the console), and `identity: { ownerEmail, connectorTtlSeconds?, connectorGrantDays? }` (default token lifetime 120 seconds; connector access lasts `connectorGrantDays`, default 90, `0` = no end until revoked). External `trust`/`connectorIssuer` configuration is rejected. Derive issuer `<publicOrigin>/auth` and separate owner/connector resource identifiers from that origin; the resource identifiers are HTTPS names even in loopback HTTP development. A development origin's port must match `listenPort`. Init creates the owner account/identity database, generates the server secret, encrypts the stable server/owner-bootstrap credentials in the vault and writes the initialization marker last. It neither listens nor requires a publicly reachable issuer. Normal startup opens that state with the vault passphrase alone. Reviewed origin/email/bridge scope changes and old external-issuer state fail closed; there is no automatic credential migration.

Connector configuration supplies `hostOrigin`, `tunnelOrigin`, pinned `issuer` (the host's `<publicOrigin>/auth`), an explicit loopback `localEndpoint`, and bounded `renewalLeadMs` (default 30000). Init requires exact destination confirmation, redeems enrollment and persists the encrypted approved record. Every launch obtains a fresh token before connecting: local initialization can consume the invitation token's remaining lifetime. Normal startup refuses changed host/destination/issuer. Renewal deliberately stops/rebinds native generations; active work can be interrupted and is never automatically replayed.

Passphrases and passwords use native intercepted console prompts; Bun 1.4.2 raw-mode input failed in the real Windows terminal probe, so the launcher uses `Console.ReadKey(true)` with a private UTF-8 result pipe instead. Native keyboard helpers enable their own Ctrl+C handling before showing the prompt; the launcher does not rely on Bun raw mode. Automation must explicitly select `--secrets-stdin` and send one bounded JSON line over a trusted pipe: normal launch accepts only `passphrase`; host init also requires `confirmPassphrase`, `ownerPassword` (12..128 characters); connector init also requires `confirmPassphrase`, `enrollmentToken`, `approvedEndpoint`. Never place real values in argv, environment, shell-history literals, URLs or routine logs.

Stdout is structured lifecycle status, not secret output. Host `listening` means local composition is running, not verified public availability. Connector `ready` follows native acknowledgement and the secret end-to-end probe. Enter `q` then Enter, or use Ctrl+C, for controlled shutdown. Signal handlers are also installed; forced OS termination uses the guardian boundary rather than promising a graceful signal delivery. Missing/incomplete state and unexpected generated artifacts reject instead of resetting/adopting them. The bootstrap launches a breakaway lifetime-pipe guardian; only native engines belong to its kill-on-close Job Object. A confirmed parent-only termination kills/waits for those children and removes their validated config/token files. Destroying the guardian itself or losing the OS remains a distinct boundary.

Observed Windows/Bun 1.4.2 proof: 20 focused CLI/native/proxy tests passed; after the final console change, 5 CLI tests and type checking passed again. `bun scripts/verify-cli.ts --frp-dir /absolute/verified/frp-directory` ran independent actual CLI processes, a maintained temporary issuer, real frps/frpc and real MCP SDK clients. Modern negotiation and legacy initialize/read worked; discovery/write, renewal, restart, anonymous denial, unpublish, orderly shutdown, parent-only kill cleanup and sampled-secret diagnostic checks passed. Separate real ConPTY probes verified hidden Unicode entry, backspace and Ctrl+C cancellation. These are loopback tests, not public HTTPS/WSS, second-PC or hosted-client proof.


### Internal encrypted vault

`src/secrets/vault.ts` provides `createVault`, `openVault`, `get/set/delete`, `changePassphrase`, `backup` and `close`. See [the vault contract](ARCHITECTURE.md#internal-encrypted-vault). Standard age-encrypted `key.age` protects a generated data identity with a passphrase; `secrets.age` protects entries. Platform SQLite stores references/policy only. A dedicated SQLite writer lock prevents two owners.

Wrong unlock material, malformed/mixed/future payloads and unsafe filesystem permissions fail closed. Writes replace encrypted files atomically; uncertain replacement faults the vault instead of guessing or replaying. Password changes rewrap the identity only; encrypted backup creates a separate new private directory. Values, file sizes and operation queues are bounded.

Callers supply unlock material. Hidden-prompt/FD startup and the runnable host/connector CLI are not implemented by this storage API. Secure unattended startup needs external unlock-material injection; do not save a plaintext key beside the vault. Lost-passphrase and valid-old-backup rollback limits remain. The native keyring backend and dependency have been removed without inspecting/migrating existing credentials.

### Durable credential verification and revocation

`openCredentialStore` stores host-assigned IDs, trusted token issuer/subject/jti, issuer-qualified owner mapping, purpose/audience, scoped capabilities/bridges, expiry and sticky revocation. It stores no bearer tokens or signing keys. Identity/policy is immutable; a revoked ID/token tuple cannot be reused. This is a host-library API, not a public registration endpoint.

The ordinary verifier remains bound to a registered jti. Enrolled connectors explicitly renew through their active stable issuer-client grant: new JWT registration and old-token revocation are atomic. Subject matching or an arbitrary refreshed token is insufficient. Native reservation/control rebinding is separate.

`createCredentialAuthority` implements the existing `CredentialVerifier` for agent/connector JWT access tokens. It pins issuer, JWKS URL, purpose audience, asymmetric algorithms and `at+jwt`; verifies the signature/claims; then reads current catalog policy. Token owner/bridge hints cannot grant rights and token scopes only narrow catalog rights. HTTPS is mandatory except explicit literal-loopback fixtures; JWKS redirects, oversized data and unbounded work are rejected. Browser sessions and opaque tokens are not accepted by this verifier.

Local `authority.revoke(id)` commits before aborting its live signals. A configurable bounded sweep observes external catalog changes and expiry; authority close/store failure invalidates live access. The gateway consumes these signals to stop owned requests; native frp uses its existing callback/heartbeat cleanup. Changing a database flag alone does not promise instantaneous raw-stream termination.

### Owner-authorized connector enrollment

`createEnrollmentService` / `createEnrollmentServer` implement owner bearer authorization, short-lived one-use invitations, registered-not-ready redemption, status, revocation, self-abandon and reviewed JWT renewal. Owner/connector/issuer/destination cannot be chosen by the request. The host selects the embedded Better Auth connector adapter and actual authenticated client administration/deletion. The generic protected-DCR adapter remains a reference for independent standards interoperability tests, not a host configuration fallback.

`enrollConnector` requires approved loopback consent before HTTP. `createConnectorStore` saves config and credentials as one encrypted vault CAS entry; metadata reads omit secrets. `renewConnector` uses the persisted provider client secret, registers its fresh token and saves the new bundle. The host never receives/selects the local endpoint. Native readiness is not implied.

The reviewed issuer profile requires protected registration, management tokens, same-origin HTTPS endpoints and JWT client_id/jti. Bootstrap references an initial-registration token in the host vault. No provider account/public route is automatically configured; browser Origin/cookies are not supported by this bearer-only API.

| HTTP route | Required authorization | JSON body |
| --- | --- | --- |
| `POST /enrollments` | Owner agent, bridge:manage | `version:1`, requestId UUID, bridgeId, ttlSeconds |
| `GET /enrollments/:operationId` | Same bridge owner | None |
| `POST /enrollments/:operationId/revoke` | Same bridge owner | `version:1` |
| `POST /enrollments/redeem` | `Enrollment <capability>` header | `version:1` |
| `POST /connectors/renew` | Fresh issuer JWT of the active enrolled client | `version:1` |
| `POST /connectors/abandon` | Current registered connector JWT | `version:1` |

TTL is 1–600 seconds and clipped to creator/token expiry; the delegated connector grant lasts `identity.connectorGrantDays` from creation (default 90; `0` = no end until revoked). Renewal does not move that end; the owner can extend it with `POST /owner/enrollments/<id>/extend` (Extend access in the console), which also revives a connector whose grant had already ended. The low-level client port uses `{version:1, token}` internally; `enrollConnector` accepts `enrollmentToken` and handles that mapping. Never place either credential in URLs or command arguments.

### Owner-authorized bridge publication

`src/bridge/service.ts` connects verified owner credentials, durable commands and native binding withdrawal. `src/gateway/management.ts` is a separate loopback-only bearer facade, not browser login or automatically published ingress. The verifier must grant agent use, `bridge:manage`, the specific bridge ID and the correct owner. Creation uses the verified principal and a server-generated immutable connector ID; no caller-supplied owner, connector or local destination is accepted. A newly created bridge starts unpublished.

| Endpoint | Input/result |
| --- | --- |
| `POST /bridges` | `{version:1, requestId:UUID, bridgeId}`; applied creation receipt |
| `GET /bridges/:bridgeId` | Current revision, desired state and independently checked connection state |
| `POST /bridges/:bridgeId/publication` | `{version:1, requestId:UUID, bridgeId, expectedRevision, desiredState}`; durable operation receipt |
| `GET /operations/:operationId` | Same-owner, bridge-scoped accepted/applied/failed receipt |

Every new publication command advances the revision, including explicit same-state reassertions. Stale revisions conflict without mutation. Exact owner/requestId replay returns the existing operation; changed content with that ID conflicts. Command acceptance and policy changes share one immediate SQLite transaction. The 10,000-record journal refuses new commands at capacity rather than discarding replay protection.

After commit, binding invalidation aborts current gateway access synchronously before acceptance is acknowledged. Native cleanup then changes the receipt to applied or failed; failed cleanup retains the safe desired policy and quarantines the native port. Applied publication policy is not ready: the connector still needs a current authenticated binding/probe. A transport failure after submission is not evidence of rollback; query/replay the same requestId, not a new command.

One service worker claims a process-held SQLite sidecar lock. Restart marks interrupted accepted operations failed without reverting desired policy, inventing readiness or replaying app writes. Service, gateway and native bindings belong in the same host composition; the lock is not distributed revocation. Close the facade, await service work, then close native/storage resources. The browser-safe `ManagementApi` remains a port for a future CSRF-protected browser facade, not an implementation of browser authentication.

Verification: `bun test test/publication.test.ts` and the enhanced `scripts/verify-native-lifecycle.ts --frp-dir ...`. The Windows live proof uses real signed credentials, management HTTP, durable stores, gateway, frps/frpc and a temporary app. It covers create/publish, denied cross-owner/stale commands, waiting versus ready, active-stream shutdown before acknowledgement, native cleanup, receipt replay and independent-worker interruption followed by database/gateway/native restart. Production accounts, public HTTPS and other PCs were not exercised.


## Implemented boundary

`src/transport/bridge-proxy.ts` implements fixed-upstream streaming with node:http/httpxy 0.5.6. `src/app/host.ts` composes it with required identity/binding providers. Enrollment and native control remain separate private components until final application composition; no production account, console or Cloudflare configuration is silently supplied.

The registration fixes the public origin, endpoint path and literal-loopback upstream URL. The caller must supply a real credential verifier and explicit concurrency, body and total-duration limits. A grant carries an authority-owned `credentialId`, an expiry timestamp and an authority-owned revocation signal. Credential IDs must uniquely identify credentials, not model-provided actor labels.

The component:

- Fails closed on unknown hosts/paths, invalid Origin, failed authorization, expiry, revocation and unpublish.
- Does not forward caller identity/forwarding headers or the gateway bearer token. An upstream credential is a separate explicit registration option. MCP headers, body, status and streaming responses are preserved.
- Uses Node request/response and upstream stream lifecycle events. Normal request-body completion is not treated as cancellation of the response.
- Closes upstream requests/responses on cancellation, deadlines and authority-owned revocation. Unpublish stops active access as well as admission. Ending a stream does not manufacture a tool success/error or undo a committed write.
- Keeps concurrency and request duration bounded. Oversized known bodies are rejected before forwarding; oversized streaming uploads are terminated when detected. The application remains responsible for transactional side effects.

The gateway authorizes the owner principal, credential use/capability/bridge scope and current binding revision/generation before forwarding. Binding invalidation terminates current exchanges. Loopback port availability is not binding ownership. `src/main.ts` is the package entry (`bin`) that `bunx` runs on Windows, Linux and macOS.

`src/storage/host-store.ts` implements filesystem-only host metadata with atomic revision checks, immutable ownership and close/reopen behavior. Schema v2 adds the publication command journal in the same database and migrates v1 without replacing bridge records. It refuses unrelated/unsupported/corrupt databases. Low-level `bridges.save` alone does not terminate active bindings: live management must use the publication service.

`src/tunnel/admission.ts` checks credential-pinned host reservations against current owner, connector, revision, generation and port. `src/tunnel/frp-hook.ts` implements a bounded loopback-only frp 0.72.0 callback listener with server-owned session namespaces/epochs and credential checks on Login, Ping and NewWorkConn. It requires an injected real verifier and native OIDC validation; it neither issues credentials nor confirms bindings. Client metadata is not identity.

### Owned native bindings

`src/runtime/assets.ts` publishes supplied release assets into an owner-only cache and checks SHA-256 before use. Callers supply pinned bytes/notices; this is not a downloader or completed release package. `src/runtime/supervisor.ts` owns child lifetimes. Windows uses a bootstrap plus breakaway lifetime-pipe guardian, with native children atomically assigned to a kill-on-close Job Object. Windows cleanup rejects if unconfirmed rather than treating the bootstrap's termination as proof. POSIX normal shutdown uses a process group; forced-parent cleanup there is not established.

`startNativeHost` in `src/tunnel/host.ts` starts only its own frps 0.72.0 and private admission/admin/control listeners. It holds an instance lock and commits generation increments independently. `connectNativeConnector` in `src/connector/runtime.ts` loads the encrypted enrollment record, starts a secret-protected fixed-destination relay and frpc, and awaits host acknowledgement. Enrollment alone remains `registered`; ready additionally requires native online status and an authenticated HMAC nonce probe through the actual tunnel. Probes do not touch the application.

The private binding API requires connector bearer authentication; Origin/cookies are rejected. `POST /bindings/reserve` accepts only `{bridgeId}` and returns the assignment plus a per-binding relay secret. `POST /bindings/status` and `/bindings/withdraw` accept the version-1 assignment. Keep responses out of routine logs. The CLI loopback facade explicitly composes these paths with enrollment/owner/MCP routes and rebuilds only this private control Host; engine hook/admin paths remain unroutable. Its production HTTPS ingress is not configured or verified by launching it.

Binding leases abort on credential expiry/revocation or policy/generation change. Native admission rechecks reservations on heartbeat/work connections. Failed withdrawals quarantine their ports until native listener closure; they do not silently recycle them. Host probes run every 250 ms, connector status checks every 500 ms, with bounded network deadlines: network loss detection is not instantaneous. Renewal must persist the new credential through the existing enrollment client, stop the old session, then use `reconnectNativeConnector`; no application writes are retried.

Verification:

```sh
bun test test/native-lifecycle.test.ts test/bindings.test.ts test/frp-admission.test.ts
bun scripts/verify-native-lifecycle.ts --frp-dir /absolute/path/to/verified/frp_0.72.0_release
```

The native verifier uses synthetic signed JWTs, the real durable authority, encrypted connector storage, temporary apps/databases and actual frps/frpc. Native JWT/config files are owner-private and removed on orderly shutdown and the tested Windows parent-only termination path. Guardian/OS destruction can still leave protected artifacts; the CLI refuses to adopt such state. Raw credentials never belong in platform metadata.


The vault uses `age-encryption` 0.3.1 (BSD-3-Clause) and serialized disposable KDF workers, not custom cryptography or a platform secret daemon. Application-owned private directories/files are required: current-user POSIX ownership/modes or explicit Windows ACLs verified through system Windows PowerShell. Links/hardlinks and unsafe permissions reject. Windows file replacement is tested, but directory flush/power-loss guarantees are not claimed. Same-user process compromise and guaranteed JS memory erasure are outside this boundary.

No firewall, DNS, Cloudflare account, Windows service or private app configuration is modified by this library.

## Cancellation decision

**Transport disconnect alone is not a reliable end-to-end cancellation contract through the tested Cloudflare HTTP path.**

Local regression tests pass, but public tests showed that an ordinary MCP client's abort did not reach the gateway/upstream in time. Credential expiry, revocation and unpublish did stop upstream work; the SDK consumer could nevertheless wait for its own timeout after the incomplete stream. Finishing HTTP framing instead of resetting the socket did not resolve that downstream behavior. These are retained failing scenarios, not suppressed failures.

The supported explicit control path is:

1. An active MCP request has an opaque `X-Axbridge-Request-Id`. A client may provide a UUID, or read the generated value from the response header.
2. A controlled client sends `POST <registered-endpoint>/cancel` with that ID in the header and the same credential. It separately aborts its own local SDK call.
3. The gateway authorizes the control request and matches **credential ID + request ID**, then closes the selected upstream exchange. Other credentials cannot cancel it. A control slot remains available even when normal request admission is full.
4. `202` means the cancellation was accepted for an active exchange, not that application processing or a database rollback has completed. The upstream application must cooperate with transport cancellation. `404` means no matching active request; it is not proof that an earlier write never happened. A cancellation sent before request registration is not a guaranteed early-cancel mechanism.

This endpoint is an axbridge control API, **not an MCP-standard endpoint**. Generic MCP clients do not automatically call it. The SDK fixture demonstrates the opt-in behavior; a shipping client integration, OAuth flows and hosted-client compatibility are not implemented. Every ordinary request must still have a bounded deadline. Do not advertise transparent immediate cancellation for unmodified Claude/Codex or arbitrary clients.

## Verification

Environment observed: Windows x64, Bun 1.4.2, frp 0.72.0, cloudflared 2026.6.1, official MCP server/client SDK 2.4.0. Only synthetic tools and temporary SQLite databases were used. Both client and server processes ran on this PC; requests traversed the real public Cloudflare HTTPS and WSS hostnames.

| Scenario | Observed result |
| --- | --- |
| Previous vault-wide regression run | 61 passed, 1 POSIX-only skip on Windows; 233 assertions |
| New real-database HostStore contract tests | 15 passed |
| HostStore live separate-process persistence/CAS | Reopen passed; same revision produced 1 success/1 conflict and durable revision 2 |
| New admission policy/private HTTP hook regressions | 13 passed |
| Current affected credential/gateway/admission regressions | 30 passed, 0 failed; 145 assertions |
| Real authority gateway/process proof | Zero forbidden upstream contacts; local/external revocation, expiry, store loss and fresh-process revoked-token denial passed |
| Actual local frps/frpc OIDC/WS admission | Two owner bindings; invalid JWT, scope/port/type/group spoofing, work-token substitution, stale generation, expiry, revocation and hook outage rejected |
| Enrollment regression evidence | Full run: 83 pass/1 failure/1 POSIX skip; DTO mapping fixed, targeted 1 pass/4 assertions; typecheck passed |
| Actual protected enrollment proof | Independent single redemption, vault reopen/renewal, host restart, real issuer deletion, lost-response indeterminate/no-replay passed |
| Internal vault contracts | Reopen, serialization, rotation/backup, bounds, corruption, duplicate/future/mixed payload denial and close behavior passed |
| Actual vault processes and independent format | Lock contention/owner kill, crash/IO fault boundaries, private ACL rejection, encrypted-artifact checks and bidirectional Go age 1.3.2 interoperability passed |
| Maintained OAuth components | Bun client + Node issuer: discovery, JWT verification, opaque token introspection/revocation and invalid credential/resource/audience/signature rejection passed |
| TypeScript checking | Passed |
| Public WSS/frp and real MCP negotiation/read/write | Passed, with system CA validation |
| Explicit public cancellation, including upstream task completion | Passed; final measured control round trip + completion 385 ms |
| Public disconnect after write and reconnection | Passed; no automatic duplicate write |
| Ordinary public MCP abort without the control API | Failed to stop upstream promptly |
| Prompt SDK result completion after managed expiry/revocation/unpublish | Failed latency requirement; upstream work stopped |

The positive public run selected `public-auth-and-data`, `public-explicit-cancellation` and `disconnect-and-recovery`. Its success does not imply the retained negative scenarios pass.

New storage/admission checks do not broaden the earlier public frp/MCP proof. Native admission used two synthetic signed identities and local discovery/JWKS, not a production provider or a second physical PC. All seven native stages passed across the initial run and a corrected targeted rerun. The first work-token substitution probe incorrectly treated an already A-authenticated pooled channel as a newly B-authenticated channel: frp maps `poolCount=0` to 1. The corrected probe consumes any valid prefill, observes rejection of a new work connection and checks that subsequent access cannot reach the upstream.

### Local checks

```sh
bun install --frozen-lockfile
bun test test
bun run typecheck
bun scripts/verify-host-store.ts
```

### Reproduce vault and identity compatibility

No OS keychain or Secret Service is needed. Run the vault regressions under Bun; the complete live verifier also needs a separately verified standard age CLI:

```sh
bun test test/vault.test.ts
bun scripts/verify-vault.ts --age /verified/age-executable
```

The verifier uses isolated encrypted files and actual independent processes. Fault injection is child-local; no production test hook or shared module mock exists. Go age receives identities/plaintext over anonymous pipes. It only scans its own synthetic artifacts for known synthetic markers and removes its fixtures/processes afterward.

The OAuth fixture additionally requires supported Node.js, runs its development issuer on random loopback, and persists/reopens its client credentials through the vault:

```sh
bun scripts/verify-identity-compatibility.ts
```

Observed: Windows x64, Bun 1.4.2, Node 24.16.0, age-encryption 0.3.1, independent Go age 1.3.2, openid-client 6.9.1, oidc-provider 9.15.1 and jose 6.2.19. The previous native keyring experiments are historical, not a required backend. macOS/Linux filesystem execution, real reboot/power loss, full-disk exhaustion and compiled worker/ACL-tool packaging remain unverified.

Important observed limits: oidc-provider warns that Bun is unsupported, so the fixture runs it under Node rather than hiding that warning. Its structured JWT access tokens cannot be introspected or revoked at the issuer endpoints (`unsupported_token_type`); both outcomes are explicitly checked and reported. The agent candidate therefore exercises opaque access tokens for issuer-managed revocation; the connector candidate exercises a resource-bound JWT. Connector JWT revocation still requires durable platform credential checks/invalidation, not signature validation alone. The issuer's development in-memory adapter warning is expected and must not be used in production.

These are component choices/compatibility evidence, not a selected cloud vendor or deployed authentication service. JWT credential verification and durable policy/revocation are implemented; production issuer provisioning, browser authorization-code/PKCE callbacks, opaque-token policy integration and hosted-client compatibility remain unverified. No gateway authentication is bypassed to run the probes.

### Reproduce connector enrollment

Requires Bun and supported Node.js for the isolated maintained issuer:

```sh
bun test test/enrollment.test.ts
bun scripts/verify-enrollment.ts
```

Only synthetic clients/vaults/catalogs are created and removed. Production requires HTTPS; HTTP is explicitly limited to loopback fixtures. Success is `connection: registered`, never `ready`. The complete verifier passed on the final client after the request DTO mapping fix; no second clean full-suite run is claimed.

Uncertain external issuance is not blindly retried. The owner inspects/revokes using its request ID; unknown issuer cleanup stays unknown. Local persistence failure attempts self-abandon and reports its outcome. Client-secret rotation, browser/opaque-token enrollment, public/cross-PC and native startup/rebinding remain separate.

### Reproduce durable credential enforcement

```sh
bun test test/credential-authority.test.ts test/gateway.test.ts test/frp-admission.test.ts
bun scripts/verify-credential-authority.ts
```

The live probe starts isolated signed-token/JWKS and app fixtures, uses real gateway streams and separate catalog-revocation/restart processes, and removes its temporary metadata. The native frp admission verifier below now uses the concrete durable authority as well. Neither probe configures a production issuer or changes existing private applications/infrastructure.

### Reproduce local native admission

Use separately verified frp 0.72.0 binaries. The fixture allocates isolated loopback ports, starts a temporary signing/discovery fixture and actual frps/frpc processes, then removes its credentials/configs and stops its processes. It does not use Cloudflare, alter DNS/firewalls/services or publish a private application.

```sh
bun scripts/verify-frp-admission.ts --frp-dir /verified/frp-directory
```

Optional `--only` accepts comma-separated stages: `invalid-credentials`, `scope-denials`, `session-token-substitution`, `generation-reconnect`, `expiry`, `revocation`, `hook-outage`. Existing raw flows depend on native heartbeat/control cleanup; a hook rejection alone is not instantaneous active revocation. Gateway invalidation and lifecycle completion remain separate integration requirements.

### Reproduce public tests

Use a separately verified frp 0.72.0 binary directory. The fixture requires explicit opt-in and these preconfigured routes on an already-running Cloudflare Tunnel:

- `axbridge.axsdk.ai` -> `http://127.0.0.1:18080`
- `connect-axbridge.axsdk.ai` -> `http://127.0.0.1:17000`

Ports 17000, 18080, 39172 and 39173 must be free. Never point these fixture routes at a private application to run a test. The script creates random credentials and a random bridge path, starts frps/frpc, and removes its temporary configuration/database and processes on exit. It does not install or start cloudflared or change DNS.

```sh
bun scripts/verify-public-tunnel.ts --allow-public-test --frp-dir /verified/frp-directory --only public-auth-and-data,public-explicit-cancellation,disconnect-and-recovery
```

Omit `--only` to exercise all scenarios, including the known failing transparent-cancellation and downstream-termination checks. That full run is expected to exit unsuccessfully until those requirements are resolved. `--legacy` selects the SDK's legacy handshake; a legacy stateless-fixture cancellation probe also failed, so no legacy cancellation guarantee is claimed.

## Remaining platform design

The intended distribution remains one platform-specific Bun executable supervising frp/cloudflared. The real Windows/Bun host/connector dispatcher, public HTTPS/WSS path and a separate Windows PC's MCP have temporary isolated acceptance proof; no compiled shipping package or persistent deployed account/service is claimed. Human-facing UI/installation UX, other network/NAT configurations and hosted clients remain unverified. General web apps still need origin/cookie/redirect/asset review.

## Embedded identity compatibility

The selected direction is MIT-licensed **Better Auth 1.7.29 + `@better-auth/oauth-provider` 1.7.29**, embedded into a Bun process with `bun:sqlite`. It needs no Java runtime or separate database server. The former provider-specific profile, fixture and token-type exception have been removed; access-token verification remains strict RFC9068 `at+jwt`.

`src/identity/better-auth.ts` exports `openBetterAuthIdentity`. A trusted composition supplies a private identity directory, explicit HTTPS issuer path, distinct HTTPS owner/connector resources, a strong server secret, owner bootstrap credentials, an unlocked encrypted vault and an explicit initialize/reopen mode. `identity.sqlite` is separate from application and platform policy databases. Better Auth owns password hashing, client authentication, JWT signing and persistent identity/session data; the encrypted vault holds server/client secrets and authenticated cleanup capabilities. Protect and back up both stores.

The identity component publishes discovery/JWKS and OAuth token/introspection/revocation plus maintained owner email sign-in/sign-out endpoints. Signup, client CRUD and the JWT plugin's session-token route are not public. `connectors.provision` uses authenticated server-side Better Auth administration to assign connector-only scopes/resources; `connectors.remove` uses the actual authenticated deletion API, not a fabricated RFC7592 URL. Enrollment still authorizes owner/bridge consent and consumes one-use capabilities. Client deletion stops future issuance; platform catalog revocation/binding invalidation stops current application access.

Cleanup uses Better Auth sessions configured with a 48-hour expiry; the framework's session lifecycle applies. An authenticated capability remains usable for a retry after deletion but before durable cleanup acknowledgement. Missing/expired capability or an ambiguous create outcome fails closed instead of blindly creating another client. Trusted token helpers are not published directly: the host's owner-session action durably registers a verified token with the configured bridge scope before returning it. Signed scopes alone never grant bridge access.

Run the real isolated Windows native/MCP scenario with verified frp binaries:

```sh
bun scripts/verify-better-auth.ts --frp-dir /absolute/path/to/frp_0.72.0_release
```

The historical compiled identity-only smoke executable (`build-identity-proof.ts`) was removed with the standalone distribution; the KDF worker now always loads from the package source.

**Composition status:** `bun run start host` embeds this component and its connector adapter. One public HTTP origin serves auth metadata/sign-in, owner login/consent/client controls, management, enrollment, bindings and MCP. Only auth routes are available while startup is incomplete; application routes activate atomically after native readiness. The separate frp connector ingress is unchanged. Actual public HTTPS/WSS and second-Windows-PC MCP acceptance passed with temporary state. See the hosted OAuth section below for historical failures and subsequent successful actual-client read/write proof; persistent production operation, full management UI and shipping packaging remain separate gates.

Historical component-checkpoint checks: 40 tests passed, one case skipped, 222 assertions, and type checking passed. The real native/MCP scenario and the (since removed) compiled identity-only executable both exited successfully and removed temporary state. The subsequent host integration passed 20 affected tests/129 assertions and type checking plus the independent-process CLI scenario; see [exact host evidence and limits](ARCHITECTURE.md#observed-host-integration-proof).

## Owner access through the host origin

Use an HTTP client that keeps credentials in private memory/input and retains the returned HttpOnly session cookie:

| Request | Authentication and result |
| --- | --- |
| `POST /auth/sign-in/email` | JSON `email`/`password` for the initialized owner; maintained Better Auth session cookie |
| `POST /owner/access-token` | Exact public `Origin`, that cookie, JSON `{}`; no-store owner bearer token after durable bridge-policy registration |
| `POST /auth/sign-out` | Same-origin owner cookie; ends that session's ability to mint tokens |
| Management/enrollment/MCP requests | `Authorization: Bearer …`; the owner cookie is not substituted for an agent credential |

The owner action accepts no user ID, bridge IDs, client ID or destination. A fresh owner login/token remains available after a real host process restart; issuer keys, owner account/client and reviewed bridge policy persist. Logout and bearer-token expiry/revocation are distinct: already issued tokens retain their own bounded lifetime/policy. Owner bootstrap credentials are encrypted in the host vault for backend administration; Better Auth owns password hashing and session verification. Protect both the vault and the private identity database.

`scripts/verify-cli.ts --frp-dir /absolute/path/to/verified/frp_0.72.0_release` now exercises the actual independent host/connector CLI processes with the host-owned issuer—no Node/Java/standalone issuer fixture. Existing private accounts, app data, DNS, Tunnel and firewall settings are not changed.

## Actual public host acceptance

The actual host/connector CLI now has an explicit public acceptance mode, separate from the historical proxy-only `verify-public-tunnel.ts` fixture:

```sh
bun scripts/verify-cli.ts --allow-public-test --frp-dir C:/private/verified-frp-0.72.0
```

It requires the already approved Cloudflare HTTPS routes `axbridge.axsdk.ai` → `http://127.0.0.1:18080` and `connect-axbridge.axsdk.ai` → `http://127.0.0.1:17000`. It refuses occupied ingress ports, changes no Tunnel/DNS/firewall settings, uses production HTTPS configuration and exposes generated owner/connector state plus a synthetic MCP/SQLite app only. Without `--allow-public-test`, the verifier retains its loopback-only profile.

The full public run passed owner authentication/cookie/Origin checks, private-route and invalid-credential denial, actual frp WSS, modern/legacy MCP read/write, incremental SSE, renewal, host restart, parent-only crash cleanup and active-upstream shutdown on unpublish. Exactly one application write remained committed; temporary state/listeners were removed. See [observed evidence and limits](ARCHITECTURE.md#observed-actual-public-host-proof). This is not a persistent service, general client-abort guarantee, browser UI or hosted-client proof.

### Second Windows PC

Use only an explicitly approved SSH target with its host fingerprint verified independently:

```sh
bun scripts/verify-cross-pc.ts --allow-public-test --frp-dir C:/private/verified-frp-0.72.0 --ssh testuser@second-pc
```

Run the public verifiers serially: both need the existing ingress ports 18080/17000 and refuse another listener. The second-PC runner uses strict SSH host-key checking, a new owner-private temporary directory, a digest-checked temporary copy of the host Bun, frozen dependency installation with scripts disabled, verified frpc and the real connector CLI. It does not upgrade the remote Bun or change remote accounts/firewall/services. Enrollment/passphrases travel through stdin, not command arguments or copied configuration. The temporary MCP/SQLite app binds only to the second PC's loopback.

On elevated Windows, new private files explicitly receive the current user's ownership and a user-only protected ACL; strict owner validation is not relaxed to accept `Administrators`. A real-filesystem regression covers secure readback and refusal to overwrite an existing private destination.

Connector timing uses a host-authorized relative binding lease, not subtraction of the host's absolute expiry from the connector PC's wall clock. Reservation replies include required `leaseDurationMs`; the connector anchors this conservatively at request-start `performance.now()` and uses a process-local deadline for renewal and local shutdown. Signed/persisted expiry timestamps and host/frps validation are unchanged. Update host and connector together; older tickets without this field fail closed. System clocks and certificate validation are not modified.

Observed second-PC acceptance passed in 245.18 seconds: a real connector and loopback MCP/SQLite server ran on the approved separate Windows machine, reached through the existing public HTTPS/WSS origins. Discovery, one durable write/read, ten incremental progress events, invalid/anonymous denial without upstream contact, credential renewal, connector stop/restart without replay and unpublish denial passed. Temporary state on both machines was removed. The run retained the measured roughly 35–40-second negative clock offset; neither clock was changed. Other clock offsets/drift, independent-network/NAT topologies, browser UI and Claude web/Codex Cloud remain unverified.

Affected regressions passed in two focused runs: 17 passed/1 skipped/97 assertions for private-file, vault and CLI behavior; 18 passed/74 assertions for enrollment/native lifecycle/bindings. Type checking passed. See [exact second-PC evidence](ARCHITECTURE.md#observed-second-pc-acceptance).


## Owner-only hosted OAuth

The host creates reviewed public clients for Claude web and OpenAI's ChatGPT Plugins surface. After owner sign-in at `/auth/login`, `/auth/access` shows public client IDs and revoke/reset controls. Configure the exact MCP resource URL, manual client ID, no client secret, and `bridge:access offline_access`. The OpenAI test used OAuth without its optional OIDC email/domain-claiming feature. No open DCR, CIMD or arbitrary callback is enabled.

Better Auth owns code/S256 PKCE, signed continuations, consent and refresh rotation. Credential schema v3 associates verified tokens with sticky-revocable clients without storing raw access/refresh tokens. Browser cookies are not agent authentication. MCP resource challenges, pinned resource audiences and owner authorization apply before forwarding.

Historical focused proof: 22 OAuth/credential/gateway regressions passed (147 assertions); after a live-discovered wrapped-continuation correction, 8 OAuth/host/CLI cases passed (88 assertions), with type checking. Browser login, consent and client controls worked, but the earlier hosted execution attempts failed after connector loss and produced no synthetic commits. That checkpoint alone did not establish hosted read/write acceptance.

The second earlier browser attempt exposed a provider `oauth_query` wrapper rejected by consent handling. A failing HTTP regression now passes after normalization; signature, resource and callback checks remain mandatory, and mixed/nested wrappers are rejected. After the bounded connector-recovery fix, a fresh actual Claude web and ChatGPT Plugins run completed OAuth and read/write/read through public HTTPS/WSS. The fixture observed exactly six tool calls and two distinct durable UUID writes, matching both clients' returned nonce/results. The existing hosted OAuth regression passed again (1 case, 41 assertions). Both grants were revoked, temporary cloud registrations/state/assets removed, and ports 18080/17000 confirmed closed. See [exact hosted reacceptance evidence and limits](ARCHITECTURE.md#observed-actual-hosted-readwrite-reacceptance). ChatGPT Plugins success is not Codex Cloud execution proof.

Interactive reproduction requires explicit public opt-in and private stdin:

```sh
bun scripts/verify-hosted-clients.ts --allow-public-test --frp-dir C:/private/verified-frp-0.72.0
```

The initial stdin JSON contains `passphrase`, `ownerPassword` and `connectorPassphrase`; never put them in arguments or logs. `receipt` reports only synthetic data, token counts and role events; `q` stops owned resources. This fixture uses 600-second connector credentials and 90-second hosted tokens. It does not restart an exited CLI process or certify continuous operation; the connector's bounded transport recovery is described below. Observed temporary local state/listeners and cloud connector/plugin registrations were removed; existing Cloudflare/DNS settings were unchanged.

### Actual hosted lifecycle fixture

Add `--recovery-test` for the isolated failure/lifecycle scenario. This mode uses 120-second connector credentials, 90-second hosted tokens, an additional read-only `axbridge_probe_work` tool (1–20 seconds), and separate mutation-invocation, durable-row, active-work, completion, abort and progress counters. `workActive` in a work result includes that still-returning handler; use a later read or `receipt` to observe idle state.

Private stdin additionally accepts `status-503`, `native-loss`, `renewal` and `unpublish`. The first injects one real loopback HTTP 503 into the connector status query; the second terminates only the uniquely matched, canonical-path fixture frpc process. Recovery controls acknowledge a new confirmed generation and verify the corresponding role events. `unpublish` obtains a fresh scoped owner grant instead of reusing an expired management token. Fault/unpublish commands also support `-on-work`, waiting at most 90 seconds for active synthetic work before acting. No control is exposed through the public MCP tools.

Use actual client errors and fresh subsequent requests as evidence, not connector readiness alone. A host reconnect does not promise that a hosted client automatically ends or resumes an interrupted tool call. In particular, the exercised Claude surface retained a stale running indicator for minutes and required its real “Send now” control to replace that turn before a fresh request could proceed. This is a client-visible limitation, not transparent hosted recovery.

Observed corrected lifecycle run: real Claude 503 interruption and real ChatGPT frpc-loss interruption canceled upstream work and recovered into new generations. Fresh client requests and scheduled renewal succeeded without replay: two mutation invocations and two durable rows. Claude-specific revocation denied Claude while ChatGPT still worked; unpublish aborted ChatGPT work, ended the connector and rejected a fresh hosted read with HTTP 410. The final work counters were four started, one completed, three aborted and zero active. Type checking and the existing hosted OAuth regression (41 assertions) passed. Grants, cloud registrations, temporary state/assets and ingress listeners were cleaned up. See [exact lifecycle evidence and client-visible limits](ARCHITECTURE.md#observed-actual-hosted-lifecycle-proof); this is not automatic Claude resume, hosted numeric progress-rendering, Codex Cloud or continuous-operation acceptance.

## Bounded connector recovery

The connector closes the failed native process, relay and active upstream exchanges before attempting recovery. The host continues to revoke an unhealthy binding immediately. Recovery obtains a fresh machine credential through the existing enrolled-client authority, then reserves and confirms a new native generation. It never retains or replays application requests or mutation bodies.

HTTP 429/5xx, network/timeouts, unavailable bindings and native process loss/startup failure are recoverable, within five attempts and abortable 2/4/8/16-second retry delays. Outage recovery starts after a 2-second pause. Explicit authorization rejection, credential expiry, malformed/rejected control responses, uncertain credential persistence and unconfirmed cleanup stop the CLI. Revoked enrollment and unpublished policy cannot be bypassed by obtaining another token. Recovery stops after its bounded budget; it is not an always-on service manager.

`disconnected`, `reconnecting` and `connection_failed` events identify safe `code`, `phase`, HTTP status and attempt/delay where applicable. `ready` requires authenticated confirmation and identifies the new generation. Diagnostics do not include upstream error text, tokens, secrets or private payloads. Cancellation reaches both retry waits and in-flight issuer requests.

Ten focused recovery regressions passed (35 assertions), including a real loopback HTTP cancellation case; type checking passed. The legacy credential migration fixture was corrected to contain an actual v1 schema instead of keeping v3 hosted tables while downgrading its version marker.

The opt-in native recovery acceptance command is:

```sh
bun scripts/verify-cli.ts --allow-public-test --recovery-test --frp-dir C:/private/verified-frp-0.72.0
```

It uses isolated state, a securely staged/atomically published one-shot HTTP 503 marker and only its own frpc executable for process-loss injection. It checks real MCP read/write/SSE, new generations after control/native/host loss, application handler invocation counts (not merely idempotent database rows), and terminal unpublish/revocation. Public HTTPS/WSS opt-in uses the existing approved origins without changing Cloudflare/DNS. This is distinct from actual Claude web/Codex Cloud acceptance.

Observed recovery acceptance: Windows/Bun 1.4.2 and frp 0.72.0 completed 18 scenario checks through the existing public HTTPS/WSS origins in 326.06 seconds. A single control HTTP 503, exact fixture-owned frpc termination and host restart recovered into new generations. Real MCP discovery/read/write/incremental SSE and scheduled renewal passed. Unpublish terminated active upstream work and denied new access; explicit enrollment revocation remained terminal. Both the durable row count and actual mutation-handler invocation count stayed at one, so idempotent storage did not conceal a replay.

Forced connector-parent loss removed owned native credential artifacts; recovery diagnostics contained none of the synthetic credentials. Temporary state/assets were removed and both loopback ingress listeners were confirmed closed. This was same-PC public transport acceptance, not a repeat second-PC recovery test, real Claude/ChatGPT/Codex Cloud execution, always-on operation or a packaged release. The historical first spontaneous fault remains unknown; the reproducible single-failure terminal behavior is now repaired.

## Interrupted MCP response diagnosis

Run the isolated wire/SDK comparison with `bun scripts/verify-interrupted-response.ts`. It uses a real SDK MCP handler and progress notification, then ends the response either directly or through the product gateway's credential-revocation path. It uses ephemeral loopback ports, no public services, no credentials and no writes; every listener is closed afterward.

On Windows/Bun 1.4.2 with MCP SDK 2.4.0, both negotiated protocols (`2025-11-25` and `2026-07-28`) delivered EOF within 0–1 ms, but the tool promise remained pending and rejected only at its configured 1.2-second timeout. Direct and gateway paths behaved alike; each invoked the handler once and left zero gateway exchanges. EOF is not a terminal JSON-RPC response, and closing an HTTP response does not necessarily settle a client tool promise.

This isolates an SDK waiting behavior, not Claude's private implementation or its exact timeout. No product transport change was justified. The existing actual-hosted lifecycle evidence remains the browser proof; this diagnostic did not rerun Claude/ChatGPT or Cloudflare. For the previously observed Claude stale turn, use its actual **Send now** control with a fresh read-only request after recovery; never automatically retry an interrupted write whose outcome is unknown. See [diagnostic evidence and limits](ARCHITECTURE.md#interrupted-response-investigation).

## Owner bridge management

Open `/owner` on the running host (or follow **Manage bridges** from `/auth/access`). Sign in with the configured owner account. Bridges are owner-created records: **New bridge** takes a name (lowercase letters, digits, hyphens; reserved host names such as `auth`, `owner`, `api`, `mcp` are refused; a deleted name can never be reused) and reserves three ports from the `forwardPorts` pool with no restart. **Delete** unpublishes, revokes the bridge's connector enrollments, releases its ports and retires the name; existing hosted-client grants stay valid for the owner's other bridges because every token is scoped to the owner's live bridge set at request time. The console never accepts an upstream URL; the connector still approves its local MCP endpoint on its own PC. The connector still approves its local MCP endpoint on its own PC.

- Create a registration, publish/unpublish using its displayed revision, and explicitly refresh connection status. **Published / waiting** is not **Ready**.
- Issue a 120-second one-use enrollment token. Its actual expiry can be earlier if the issuing credential expires. Enter it in the connector's private prompt. The page does not persist the token, and refresh/navigation clears it.
- Read the latest 100 durable enrollment summaries per bridge, check an older enrollment by operation ID, and revoke its connector grant. Issuer cleanup is displayed separately.
- Inspect publication receipts by operation ID or reconcile an uncertain write by **request ID**. These are distinct identifiers. Accepted does not mean applied; check again to observe the final receipt. Writes are never retried automatically.
- Follow **Client access** to revoke/reset a reviewed hosted client without revoking other clients. Unpublish and revocation require confirmation.

The browser façade keeps management bearer credentials server-side. Mutations require a valid owner session, exact same-origin `Origin` and JSON. Existing bearer-only management and MCP authentication remain separate. Responses are non-cacheable, and the UI retains the existing restrictive CSP.

| Method | Browser façade |
|---|---|
| GET / POST | `/owner/bridges` — status list / registration |
| POST | `/owner/bridges/:id/publication` |
| GET | `/owner/operations/:operationId`, `/owner/requests/:requestId` |
| POST | `/owner/enrollments` |
| GET / POST | `/owner/enrollments/:operationId` / `…/:operationId/revoke` |

Repeat the isolated Windows/native browser scenario with `bun scripts/verify-owner-ui.ts --frp-dir C:/private/verified-frp-0.72.0`. The first private stdin line is JSON containing `passphrase`, `ownerPassword` and `connectorPassphrase`. The fixture reports its ephemeral origin and synthetic owner email; sign in through the real page. To connect its disposable loopback MCP server, send `{"command":"connect","enrollmentToken":"<token from the page>"}` through that same private stdin pipe. Send `q` to stop owned roles and remove temporary state. Never put these secrets in command arguments or logs. No Cloudflare route, real application or external account is involved.

Observed evidence: [local owner console acceptance](ARCHITECTURE.md#observed-owner-bridge-management-proof) and [public owner UI with a second PC](ARCHITECTURE.md#observed-public-owner-ui-and-second-pc-proof). Persistent deployment, arbitrary bridge provisioning, multi-user authorization is not claimed; `@layorixinc/axbridge` 0.1.0 is published on npm.

### Public UI / approved second-PC fixture

```sh
bun scripts/verify-cross-pc.ts --allow-public-test --owner-ui --frp-dir C:/private/verified-frp-0.72.0 --ssh approved-user@approved-host
```

This mode requires the same private first-line secret packet as the local UI fixture. It reuses the existing approved `https://axbridge.axsdk.ai` and connector WSS routes; it does not configure Cloudflare. Both ingress ports must initially be free. SSH uses strict existing host-key trust, and only a uniquely named private temporary directory receives source, the matching Bun runtime, frozen dependencies and the native connector.

After `public-owner-ui-ready`, perform sign-in, registration, publication and token issuance through the real browser. Send `{"command":"connect","enrollmentToken":"<page-issued token>"}` through private stdin to start the approved remote connector. `{"command":"probe"}` performs a read-only real MCP call and verifies the second machine identity and zero synthetic commits. `{"command":"checks"}` verifies anonymous owner/MCP rejection and a foreign-Origin mutation rejection. After browser revocation/unpublish, `{"command":"denied","status":503}` / `{"command":"denied","status":410}` checks the respective expected denial and terminal connector exit. Send `q` to stop owned roles and remove local/remote temporary state. This mode never creates bridges or issues enrollment tokens on the browser's behalf.

The public scenario passed with unchanged Tunnel configuration and actual second-PC Ready/read, revocation and unpublish. A later isolated diagnosis traced transient receipt failures to per-request OAuth issuance exhausting the provider token limit and masking HTTP 429 as 503. That defect is now repaired: the browser façade reuses one server-only grant while rechecking each owner session and current durable policy, and issuance rate errors preserve HTTP 429 with bounded Retry-After. Explicit external token issuance remains fresh and separate. See [repair evidence](ARCHITECTURE.md#observed-owner-management-grant-repair). Do not interpret the finite scenario as an always-on or error-free service guarantee.

### Owner management token lifecycle

Read-only console requests no longer mint a credential each time. The process keeps one internal owner grant until natural expiry and coalesces concurrent renewal. Every request still checks the owner session and exact current durable credential policy. Logout, revocation, missing records and changed scope fail closed; revocation during renewal cannot be bypassed by a new grant. A revoked internal grant remains denied for that policy instance rather than being silently replaced.

`/owner/access-token` is explicit external issuance and does not expose/reuse the internal console token. Revoking an external grant therefore does not revoke the console's separate grant. Neither token cache nor session decisions are persisted in browser storage or platform metadata.

Token issuance errors now expose only stable safe codes: `identity_token_rate_limited` (429, optionally numeric `Retry-After`), `identity_token_denied` (403), and unavailable/invalid provider responses (503). Internal credential revocation or policy mismatch returns 403. Provider response bodies and raw token/parser errors are not reflected. No automatic write retry or provider-limit weakening was added.

The repaired grant lifecycle also passed [actual public HTTPS and approved second-PC smoke](ARCHITECTURE.md#observed-repaired-owner-grant-public-smoke): 40 receipt form lookups returned 200, native Ready and a real remote MCP read succeeded, revocation/unpublish stopped access, real issuer saturation preserved 429/Retry-After while cached UI lookup worked, and logout denied further owner reads. Temporary local/remote state was removed and Tunnel configuration remained unchanged. This is not persistent or sustained-operation deployment.

## Operating policy: explicit unlock, bounded recovery

The current Windows/Bun launcher is an operator-unlocked process, not an installed always-on service. Every host/connector start requires its vault passphrase through the existing hidden terminal prompt or explicit private stdin channel. Passphrases are not stored in launch config, environment variables or platform metadata for automatic restart. The unlocked process holds decrypted material in memory; encrypted storage is not a claim of memory zeroization or protection from the same OS account.

- **Start:** use the normal host/connector command against initialized private state. Do not repeat `--init` on restart. Until unlock succeeds, no app listener/native connector is started. A wrong passphrase fails closed; it does not recreate an empty vault.
- **Reconnect:** a running connector may renew/reconnect under its reviewed saved consent. Retries remain finite, with the existing five-attempt 2/4/8/16-second backoff policy plus bounded operation timeouts. It is not a service manager or an unlimited restart loop.
- **Restart:** the host reloads durable registration/publication/identity state. That never implies Ready; the connector must establish a newly confirmed generation. A new process still requires explicit unlock. Do not store the passphrase merely to automate this step.
- **Pause/resume:** stale streams/bindings must not regain access just because a process resumes. If recovery terminates, review host publication/credential status and restart the existing initialized connector with explicit unlock. Do not blindly re-enroll or resend a possibly committed application write.
- **Stop:** use `q`/Enter or Ctrl+C for orderly cleanup. Forced-parent cleanup has a separate Windows guardian boundary. Startup refuses stale native token/config artifacts rather than adopting them; do not blindly delete those files or expose them in diagnostics.
- **Revoke/unpublish:** these remain durable policy decisions. Restart is not a way to restore revoked enrollment or an unpublished route. Vault contents do not back up the application's own database.

`bun scripts/verify-cli.ts --operations-test --frp-dir C:/private/verified-frp-0.72.0` implements an opt-in, isolated loopback operational scenario: twelve-minute renewal/management-grant-expiry soak, real MCP reads with independent write counters, explicit restart unlock and a bounded debugger pause of only its owned connector. It cannot be combined with public/recovery modes. The pause is not an OS sleep/hibernation test, and the command does not install a service or change power, firewall, network or clock settings. Exact acceptance evidence is recorded in ARCHITECTURE.md after the scenario completes; this command alone is not a readiness claim.

The embedded issuer uses Better Auth's supported atomic custom rate storage over its existing SQLite `rateLimit` table. Counts now expire relative to the first accepted request in a fixed window, not the most recent request. This prevents normal short-lease renewals from accumulating a lifetime quota. Existing global/provider maxima, rule windows and 429/Retry-After responses remain enforced; counters survive reopen. Fixed windows may admit adjacent-window bursts and are not an exact sliding-window limit. This change does not install automatic restart, store unlock material or retry application writes.

Observed operational acceptance: the full isolated Windows/Bun 1.4.2/frp 0.72.0 command exited 0. The twelve-minute soak passed 36 samples with zero read failures, generations 2–20 and two internal grants across expiry. A 60-second owned connector pause denied stale access and automatically recovered into generation 21. Explicit host restart unlock, persisted account/keys, terminal unpublish/revocation and cleanup passed; the application retained one write and one mutation invocation. See [exact evidence and limits](ARCHITECTURE.md#observed-real-time-operational-soak). This does not prove unattended hosting or hardware sleep recovery.

</details>
