# axbridge — project contract

## Identity and current status

- axbridge publishes local web applications as authenticated remote web services and MCP tools.
- Product statement: Make local web apps safely accessible to people and cloud agents without rewriting the apps or migrating their databases.
- This is an independent project beside axcanvas, not a feature embedded into axcanvas.
- App UI update: a bridge may expose the app's own web UI at `<bridge>.<appHostSuffix>` (per-app hostname, wildcard Tunnel route) behind owner/member sign-in with one-time grants and app-host cookies; the connector relays only to the loopback origin approved in the wizard. Verified live with axcanvas on agxbridge.ai (render, SSE, UI edit → draft → submit). In-chat MCP Apps view is designed, not built.
- Current state: the Bun host (bunx package; Windows, Linux, macOS) composes Better Auth/SQLite, encrypted vaults, durable scoped credential/revocation policy, owner publication, connector enrollment/renewal and native transport. Isolated public HTTPS/WSS and second-Windows-PC MCP read/write/SSE acceptance passed without weakening ACL/JWT checks. Owner-only hosted OAuth and login/consent/client controls are implemented; actual Claude web and ChatGPT Plugins completed real MCP writes/reads. Actual-client lifecycle acceptance verified cancellation/reconnection, fresh post-fault/post-renewal requests, client-specific revocation and terminal unpublish without duplicate mutation invocations. Claude required manual turn replacement after interrupted work, so transparent hosted completion/resume is not accepted. Owner token exhaustion is repaired with internal-only grant reuse, per-request session/current-policy checks, safe expiry/single-flight/revocation races and typed errors. The repair has actual public HTTPS/browser 40-read/rate-limit/logout and approved second-PC native Ready/MCP-read/revocation/unpublish smoke, in addition to affected regressions and isolated browser proof. A subsequent real loopback operational run passed twelve minutes of renewal/management-grant expiry, 36 read samples without failures, owned connector suspension beyond lease expiry with fail-closed access and automatic recovery, explicit host restart unlock, terminal revocation/unpublish and cleanup, with one durable write/one mutation invocation. A reproduced provider counter defect was repaired using atomic persisted fixed windows without increasing configured quotas. All owned temporary grants/cloud registrations/runtime/assets were removed; no persistent service is left deployed. Codex Cloud, unattended hosting, hardware sleep/hibernation, multi-user isolation, other launcher/network/clock profiles, packaging and MCP/axcanvas conversion remain separate gates. Published intent/enrollment never implies ready; raw credentials stay out of launcher config/platform metadata. Transparent public abort, actual hosted numeric progress rendering, raw OAuth refresh traces, vault macOS/Linux/power-loss and whole-guardian/OS-destruction recovery remain unverified.
- Recovery update: bounded fail-closed connector recovery is implemented. Real Windows/Bun 1.4.2/frp 0.72.0 public HTTPS/WSS acceptance passed single-503, native-process-loss and host-restart recovery into new generations, with one mutation handler call/one durable write, terminal unpublish/revocation, safe diagnostics and owned cleanup. The five-attempt 2/4/8/16-second policy is finite; this is not continuous-operation, second-PC recovery or real hosted-client execution acceptance. Historical first-fault attribution remains unknown.
- Distribution update: the standalone Windows executable was retired. The package `@layorixinc/axbridge` (MIT) runs with `bunx` on Windows, Linux and macOS; frp 0.72.0 is downloaded once after an interactive consent prompt (pinned upstream digests, GitHub release hosts only, verified before extraction) into `~/.axbridge/native`. POSIX gained raw-TTY hidden input and a Bun guardian that terminates the engine on parent death; service mode remains Windows-only. Linux basic lifecycle (install, consent download, host --init/host/setup) was verified on a real Ubuntu x64 host; the same lifecycle passed on a real macOS arm64 host after fixing the symlinked-tmpdir staging path; `@layorixinc/axbridge` 0.3.1 is published on npm (tag-driven trusted publishing with provenance; first verified at v0.3.1) and `bunx` resolved it on Windows, Linux and macOS.
- Guided setup update: the default/`setup` CLI now serves an authenticated local browser wizard with private one-use file bootstrap, encrypted profiles, explicit enrollment/unlock/start/stop/lock and revision-checked edits. Reviewed existing-MCP tool selection and explicit HTTP-function-to-MCP mapping are implemented with default-deny tools, write gates, schema validation and no raw fallback. Actual loopback browser/native proof covered both modes, permission narrowing, wrong/correct unlock, renewal and terminal revoke/unpublish. A new `dist/axbridge-guided.exe` passed source-free/restricted-PATH browser bootstrap and an HTTP-to-MCP write. This supersedes earlier generic MCP-conversion-pending wording only for these explicit modes; OpenAPI import, the axcanvas-specific adapter, public/second-PC/hosted-client setup and fresh-OS acceptance remain separate gates.
- Public/second-PC/hosted update: the new EXE passed public HTTPS second-PC wizard enrollment and lifecycle through the existing Cloudflare routes, actual Claude web (narrowed read) and ChatGPT (one authorized HTTP-mapped write) acceptance, and terminal revocation/unpublish. A reviewed axcanvas adapter now binds one owner-approved session with upstream conflict/replay semantics preserved. The scheduled-renewal 503 gap was then fixed by overlapped successor bindings and retiring credentials (hosts now need three forward ports per bridge); loopback and public re-measurement showed zero 503 across three renewals and a Claude call immediately after a renewal succeeded. Fresh-OS, signing/redistribution, continuous-operation and Codex Cloud acceptance remain unverified.
- Members and drain update: owner-managed members (durable bridge membership, owner-only creation/revocation, member admission at consent and token registration, member principal propagated gateway → connector → reviewed publication, per-principal application context with fail-closed lookup) and the axcanvas per-member session mapping are implemented and verified in isolation with a real PKCE flow and native engines. Replaced gateway routes and retiring connector relays now drain in-flight exchanges; a 25-second streaming call survived a real renewal. Per-call 30-second publication timeout, fresh-OS, signing/redistribution, continuous operation and Codex Cloud remain open.
- Unattended operation and long calls update: `host --protect-unlock|--install-service logon|startup|--uninstall-service|--service` add machine-bound (DPAPI) unlock material, a Scheduled Task (logon or S4U startup) and an in-process supervisor with bounded restart backoff and a private bounded log; on this PC the logon task ran the host detached, a killed host child was back serving in 23 s, and a 33-minute soak passed 197/197 probes (logoff/reboot/sleep/S4U not exercised). Publication calls are now progress-aware (30 s idle / 115 s total); retiring generations get 130 s grace after credential expiry with successor-credential heartbeats and grace-bounded rotation, so a real 90 s streaming tool survived three renewals and a credential expiry. Hosts need three forward ports per bridge. 98 affected tests/633 assertions passed.
- Dynamic bridges update: bridges are owner-created catalog records (console New bridge/Delete, reserved names, permanent tombstones, per-owner limit, three-port reservations from the `forwardPorts` pool, host store v3); `ownerBridgeIds` is only an idempotent seed. All bridges share the single hosted OAuth resource `<publicOrigin>/mcp`; owner credentials resolve to the live owned set per request, member credentials to their bridges. Verified live: new bridge created without restart → wizard Ready → real PKCE token calling it → delete → 404/tombstone/connector denied. Public-path rerun with a new bridge and hosted-client re-authorization after the resource change remain unverified.
- Proposed npm identity: `@layorixinc/axbridge`, with an `axbridge` executable. Name availability, ownership and publication are not verified.
- Product-owned UI, public documentation and code guidance use English. Preserve user-authored content in its original language.

## Goals

1. Register a local web application and give it a stable HTTPS address with access control.
2. Connect through an authenticated outbound tunnel without requiring router port forwarding or inbound firewall changes.
3. Keep the application's existing server, database and business logic in place.
4. Support both browser users and cloud agents with distinct authentication flows.
5. Convert explicitly described HTTP APIs into discoverable MCP tools.
6. Provide connection status, access revocation, publication shutdown, bounded request diagnostics and audit records.
7. Use axcanvas as the first real integration while keeping the publishing layer reusable for other web applications.

## Non-goals and limits

- Remote publication does not provide always-on hosting. If the local host or connector stops, its application is unavailable.
- Publishing does not replicate, back up or migrate an application's database automatically.
- A gateway login does not automatically provide document-level authorization inside an application.
- A tunnel does not turn HTTP into MCP. MCP conversion does not automatically authenticate users.
- Do not infer safe write tools from arbitrary website HTML, browser interactions or undocumented endpoints.
- MCP tool access does not imply an embedded editing UI. MCP Apps is a separate capability requiring its own design and real-host verification.
- Do not promise that an external submission automatically resumes an idle or completed Claude/Codex conversation.
- Do not build new cryptography, password storage, OAuth protocols or a general-purpose internet proxy from scratch.

## Architecture and responsibilities

### Cloud gateway

- Own stable public routing, TLS termination, browser authentication, application access policy and publication lifecycle.
- Prefer a dedicated hostname per published app over path-prefix rewriting to reduce application compatibility problems.
- Authenticate connectors independently from browser users and agent clients.
- Reject unauthorized requests before forwarding them to the local network.
- Protect every published route, including API calls, images, downloads, event streams and watcher endpoints.
- Use established OIDC/OAuth implementations. Provider and infrastructure choices require a focused design and compatibility proof before implementation.

### Local connector

- Initiate an authenticated outbound connection and forward only to explicitly registered applications.
- Keep each upstream host, port and protocol bound to its registration; remote requests must not select arbitrary destinations.
- Remain a transport component, not a shell executor or arbitrary URL fetch service.
- Keep app servers on loopback by default. Do not expose their unauthenticated ports directly.
- Support bounded streaming, cancellation, backpressure, connection loss and clean shutdown.
- Do not blindly replay writes after reconnecting; preserve the application's idempotency and conflict semantics.

### MCP conversion layer

- Serve standard MCP over Streamable HTTP with authenticated tool discovery and calls.
- Support OpenAPI descriptions, explicit tool manifests and application-specific adapters where required.
- Tool definitions need stable names, useful descriptions, input/output schemas, read/write classification and an explicit upstream operation mapping.
- Treat tool annotations as metadata, never as authorization checks.
- Enforce authenticated principal, application access and tool permissions on every call.
- Resolve app-specific document/session permissions through the application or a reviewed adapter. Never trust a model-supplied user ID as identity.
- Preserve structured results, validation errors, request correlation, concurrency checks and durable idempotency where supported upstream.
- Separate MCP protocol session identifiers from application document/session identifiers.
- Do not expose all upstream operations by default merely because they appear in a schema.

### Applications and storage

- Applications remain authoritative for domain data and transactional changes.
- Gateway access controls answer who may enter an app; application/adaptor controls answer which records that principal may read or modify.
- Store platform registration, access-policy and credential metadata separately from application databases.
- Local database storage does not mean data never leaves the host: requests and responses traverse the gateway. Document TLS termination and infrastructure trust boundaries honestly.

## Authentication and security invariants

- Use browser sessions for humans and OAuth or explicitly supported scoped credentials for agents; do not conflate these credentials with connector enrollment credentials.
- Scope credentials to required apps/actions, support expiry and revocation, and keep secrets out of source, URLs, tool results and routine logs.
- Fail closed on invalid credentials, unknown routes, missing policy or disconnected connectors.
- Strip untrusted identity/forwarding headers and rebuild only the headers required by the trusted upstream contract.
- Preserve Host/Origin validation, CSRF protections and CSP. Do not disable them globally to make proxying or embedding appear to work.
- Review request smuggling, redirect handling, cookie isolation, WebSocket origin/authentication and cross-app hostname isolation.
- Treat connector destination registration and schema import as security-sensitive operations. Validate destinations, references and redirects against explicit policy to prevent SSRF.
- Apply bounded body sizes, concurrency, timeouts and rate limits appropriate to each route; streaming routes require explicit policies.
- Log useful request IDs, authenticated actors, app/tool identifiers and outcomes without recording tokens or private payloads by default.
- Disconnecting or unpublishing must stop new requests and terminate active access according to a documented policy. Do not claim that changing a dashboard flag alone revokes existing streams.
- Never modify firewalls, DNS, credentials, global agent settings, unrelated services or live application data without authorization.

## First integration: axcanvas

- axcanvas is the reference consumer, not a dependency to modify without an explicit integration task.
- Reuse its existing tool registry rather than duplicating schemas and business logic. The reviewed baseline exposes 18 HTTP tools with schemas, read-only annotations and session requirements; rediscover the actual registry during implementation rather than pinning that count as an invariant.
- Its HTTP envelope carries requestId, sessionId, tool and arguments. These are not already MCP messages; the adapter must explicitly map protocol calls and application context.
- Preserve stable node IDs, graph/layout revisions, optimistic conflicts, durable request replay, drafts, Undo/Redo, immutable reviewed feedback and final Submit boundaries.
- Autosave and intermediate edits must not notify an agent. Submission, notification delivery and successful agent processing remain distinct states.
- A session ID and actor label are not authentication. Shared access requires reviewed canvas/session authorization, not just knowing a URL.
- Preserve same-origin UI behavior, static/ELK Worker assets, SSE and long-poll paths.
- Existing public-origin configuration is an integration hook, not authorization to expose axcanvas directly to the internet.

## Implementation direction

- Prefer TypeScript/Node.js for the gateway, connector and adapter ecosystem unless a measured requirement justifies another runtime.
- Select maintained protocol, identity and transport components after checking current official documentation and licensing; do not assume a provider has already been chosen.
- Keep the platform and application adapters independently testable with explicit interfaces.
- Do not create placeholder services, no-op security checks or fake cloud fallbacks.
- Any proposed CLI syntax or directory layout must be marked as a proposal until implemented and verified.
- Start with an owner-only publication policy for the first real integration; do not describe that policy as multi-user document isolation.

## Acceptance criteria

Before claiming the publishing path works:

1. An authorized browser loads the real app through its public HTTPS origin; anonymous and unauthorized users cannot access protected routes.
2. A registered connector reaches only its configured upstream; a different connector/app cannot claim or access that route.
3. Real SSE, long-poll, WebSocket where used, static assets, redirects and relevant cookies work without weakening browser security.
4. Connector loss, cancellation, credential revocation and unpublish produce explicit safe outcomes without duplicate writes.
5. An MCP client initializes, discovers the intended tools and completes real read/write operations through the adapter.
6. Invalid inputs, expired credentials, forbidden tools and unauthorized document/session access fail without upstream mutations.
7. axcanvas retains revision conflicts, replay safety, draft isolation and final reviewed submission behavior through the publishing layer.
8. Validate Claude web and Codex Cloud on their actual supported surfaces. CLI tests, local HTTP probes and MCP Inspector results are not proof of hosted-client compatibility.
9. Record exactly which identity provider, transport, platform, environment and failure cases were exercised; state unverified limits.

## Engineering workflow

- Read this contract before editing. Keep product scope, security boundaries and observed implementation status accurate.
- Required work sequence: planning -> design -> TDD implementation -> live verification. Specify scope and failure semantics first, write and observe failing tests before runtime implementation, then make them pass. Finally exercise the changed surface with real resources/processes; mocks and type checking alone are not live verification. Record observed limits, then update design evidence.
- Before runtime implementation, specify interfaces, credential ownership, failure behavior and the narrow acceptance scenario.
- Use temporary apps/databases and isolated ports for tests. Never publish an existing private app merely to test connectivity.
- Add deterministic regression tests for consumer-visible security and recovery failures. Exercise real browser and MCP surfaces when those paths change.
- Preserve unrelated user changes and keep generated artifacts, credentials, private payloads and runtime state out of source control.
- Update documentation when behavior changes. Never mark a design, mock or fixture as a deployed service or a verified cloud integration.
