# axbridge module architecture

Status: design proposal, not an implemented directory layout or deployed platform. `README.md` records the existing transport component and the exact successful/failed runtime checks. This design does not add runtime services, select an identity provider, or authorize infrastructure changes.

## Evidence and reference structures

| Reference inspected | Observed structure | Adopt | Do not copy |
| --- | --- | --- | --- |
| [frp v0.72.0](https://github.com/fatedier/frp/tree/v0.72.0), particularly [cmd/frps/root.go](https://github.com/fatedier/frp/blob/v0.72.0/cmd/frps/root.go) | `cmd/frps`, `cmd/frpc`, separate `server`/`client`, shared `pkg/auth`, `pkg/config`, `pkg/plugin`, and separate web frontends | Thin command/composition roots; separate host and connector runtimes; native transport owns its protocol | Reimplementing frp's multiplexing or exposing its unrestricted administration UI |
| [cloudflared 2026.6.1 orchestrator](https://github.com/cloudflare/cloudflared/blob/2026.6.1/orchestration/orchestrator.go) | Configuration orchestration, ingress, proxy, supervisor and credentials have separate responsibilities; a versioned configuration constructs/replaces the active proxy | Separate desired configuration from live routing; explicit versions and runtime ownership | A distributed control plane or an assumption that any config change preserves active streams |
| [Caddy v2.11.2 entrypoint](https://github.com/caddyserver/caddy/blob/v2.11.2/cmd/caddy/main.go) | A small executable entrypoint delegates to command/application composition | One executable can compose independent modules and lifecycle owners | A dynamic plugin framework, custom build ecosystem, or plugin discovery at this stage |
| [MCP SDK middleware responsibilities](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/packages/middleware/README.md) | Thin runtime adapters; protocol/domain functionality belongs elsewhere | Keep HTTP/runtime adaptation separate from protocol and application authorization | Recreating MCP or moving bridge policy into transport middleware |

Source-tree references establish patterns, not compatibility or security proofs for axbridge. Existing frp/Cloudflare tests are documented separately. The plan-role model is used to review the module proposal, not as evidence of runtime correctness.

## Product and trust boundaries

- Host mode runs on the hosting PC: management/public HTTP gateway, platform metadata, and supervised native frps/cloudflared processes. Connector mode runs on each application owner's PC and supervises frpc. Users do not receive the hosting account's Cloudflare credentials.
- The chosen MCP address is `https://axbridge.axsdk.ai/b/{bridgeId}/mcp`; connectors use `connect-axbridge.axsdk.ai`. Bridge creation does not require per-bridge DNS. The registrar fixes the allowed local endpoint; an incoming request cannot choose a destination URL.
- A registered bridge maps to an authenticated connector and a host-owned, generation-bound loopback forwarding lease. A listening port alone is not evidence that the correct connector owns it. Disconnect or lease invalidation disables routing even if another process subsequently occupies that port.
- Browser authentication, agent authorization and connector enrollment are separate credential flows. Identity comes from a reviewed verifier, not an actor label, session ID, frpc `user` string, or client-supplied metadata.
- App/session/document permissions remain authoritative in the application or a reviewed adapter. Owner-only publication is the first acceptance policy; it is not multi-user record isolation.
- Existing HTTP MCP is passed through. Converting ordinary APIs to MCP is a separate optional capability requiring an explicit reviewed operation map. The initial module structure must not silently introduce a conversion server or duplicate an application's tool registry.
- Explicit cancellation is an axbridge control extension for cooperating clients. Public client disconnects and prompt SDK completion after managed termination remain failed/limited observations. All requests require finite route-specific deadlines. Cancellation is never transaction rollback.

## State ownership invariants

Persist desired publication state, ownership, policy revision, connector/credential metadata, route binding generations and bounded audit outcomes in the host's platform database, separately from application data. Persist the connector's locally approved endpoint and enrollment metadata on that connector PC.

Keep bearer/refresh/tunnel secrets in an OS-protected secret store, accessed through a narrow provider. Database rows contain secret references or verifier metadata, not routine plaintext secret payloads. Native asset manifests contain versions, platform/architecture, digests and license notices, never user credentials. Selecting a maintained secret-store and identity implementation is a design gate, not permission to invent cryptography or ship a no-op verifier.

Keep active sockets, request correlations, revocation signals, process handles, live health and readiness in memory. Never serialize an `AbortSignal` or reconstruct an authenticated connection from a saved boolean. On restart, persisted desired publication does not imply a ready connector; routing stays closed until a current authenticated binding is established.

Local SQLite updates and remote sockets are not one transaction. A policy-changing operation must durably record desired state/revision, reject new admission, terminate owned active access, and report pending/failure until its documented runtime barrier is reached. Recovery may reconcile platform-owned desired state; it must not replay application writes.

## Proposed packaging and source layout

Start with **one private Bun/TypeScript package and one release artifact per platform**, not a workspace or separately deployed services. Host and connector are different composition roots in that package. Browser assets and native sidecar binaries have distinct build targets; they do not become independent products merely because their source is separated.

The following is a proposed eventual layout, not a request to create empty directories:

```text
src/
  cli.ts                         argument parsing and role selection only
  app/
    host.ts                      host composition, startup and shutdown ownership
    connector.ts                 connector composition and local runtime ownership
  config/
    host.ts                      immutable validated host configuration
    connector.ts                 immutable validated connector configuration
  bridge/
    model.ts                     bridge/publication/binding identity and state
    service.ts                   authorized lifecycle operations and reconciliation
    ports.ts                     repository/binding contracts owned by this domain
  identity/
    principals.ts                verified principal types, not HTTP headers
    credentials.ts               verification, scopes, expiry and live revocation
    enrollment.ts                enrollment authority using reviewed identity components
  gateway/
    server.ts                    listeners and HTTP dispatch
    management.ts                browser/control API adaptation
    public-mcp.ts                bridge-path lookup and existing-MCP forwarding
    policy.ts                    map verified identity + bridge policy to transport grants
  transport/
    bridge-proxy.ts              existing fixed-upstream streaming component
  connector/
    enrollment.ts                enrollment client, not a second credential issuer
    local-binding.ts             locally approved destination and stored registration
    agent.ts                     maintain the assigned frpc connection; report status
  tunnel/
    frps.ts                      host-native server/config/status adapter
    frpc.ts                      connector-native client/config/status adapter
    admission.ts                 translate frp login/proxy operations into policy checks
    cloudflared.ts               hosting-PC public ingress adapter only
  runtime/
    supervisor.ts                bounded restart/readiness/exit and shutdown coordination
    native-assets.ts             pinned manifest, protected extraction and verification
    platform.ts                  OS-specific process ownership capability boundary
  storage/
    host-store.ts                platform SQLite repositories and migrations
    connector-store.ts           connector-local metadata persistence
  secrets/
    store.ts                     protected-secret provider boundary
  wire/
    control-api.ts               versioned serialized control request/result schemas
    enrollment.ts                versioned enrollment exchange schemas
  ui/
    index.html                   bundled administrator console
    app.ts                       API client and UI state; no server imports
test/
  unit/
  integration/
scripts/                         release build and explicit public verification tools
```

Do not split every file in advance. Implement an owned module only when an end-to-end slice needs it. A `ports.ts` is justified for the bridge's actual external capabilities; it must not become a global interfaces dump. Keep other interfaces next to their owner. Do not introduce a service locator, dynamic plugin registry, general message bus, or a generic `utils`/`common` package.

`src/bridge-proxy.ts` remains where it is today. When the real gateway first composes it, move that exact implementation to the proposed `transport/bridge-proxy.ts`, migrate every test/script import, and remove the old path. Do not create a second proxy implementation or a re-export compatibility shim. This design-only change does not perform that move.

## Responsibilities and dependency rules

| Owner | Owns | Must not own |
| --- | --- | --- |
| `app` | Dependency construction, host/connector role selection, the process-wide shutdown sequence | Domain policy or request-body forwarding |
| `bridge` | Ownership checks on bridge commands, desired publication state, policy revisions, binding lease generations and effective publication state | HTTP objects, UI state, native process spawning |
| `identity` | Verified principal/credential leases, identity-provider adaptation, enrollment authority and revocation controllers | Application document permissions or browser-selected identity |
| `gateway` | HTTP facade, browser CSRF/session boundary, agent credential verification, route resolution and grant projection | Direct SQL, raw native process control, or a second bridge-policy implementation |
| `transport` | Stream/request lifecycle, fixed target, route limits and credential-scoped cancellation | Issuing credentials, selecting arbitrary destinations or converting APIs to MCP |
| `connector` | Local consent/configuration, enrollment client, bound destination and connector lifecycle | Cloudflare account secrets, public user authentication or choosing host forwarding ports |
| `tunnel` | Engine-specific config/events and frp callback adaptation | Being the authority for bridge ownership merely because a client supplied metadata |
| `runtime` | Verified native assets and process-tree ownership, readiness, bounded restarts and cleanup | Application write replay or changing unrelated services |
| `storage` / `secrets` | Concrete persistence and protected-secret implementations of owner-defined interfaces | Making authorization decisions or owning user application databases |
| `wire` / `ui` | Serialized API contracts / presentation through those APIs | Runtime handles, secret providers, Bun filesystem or SQLite imports in browser code |

Composition roots import concrete adapters. The bridge domain depends on its own narrow repository/binding ports, and concrete storage/tunnel adapters implement them. `gateway/policy.ts` adapts the identity authority and bridge policy to `BridgeGrant`; the identity module does not import the HTTP transport. Avoid `bridge -> storage -> bridge` runtime cycles through dependency injection and type-only imports.

The request hot path is: public route lookup -> credential verification -> bridge policy/current binding check -> fixed-target proxy. It must not spawn a process, allocate a forwarding lease, import a schema, or perform an enrollment exchange. No cache is required initially; any later cache must be keyed/invalidateable by policy and binding generation, not by an untrusted session ID.

The user-facing owner console may be published at `axbridge.axsdk.ai` only after its browser authentication, policy and CSRF protections are ready. This is different from private engine administration, enrollment bootstrap and frp callback listeners, which are never added to public ingress. Localhost alone is not authentication. Initial setup stays loopback-only; neither the CLI nor a fresh config silently creates public routes.

The current shared cloudflared Windows service is not owned by axbridge. A future managed-ingress mode needs an explicitly provisioned application-owned tunnel/credential. Existing external ingress may be observed and used as configured, but axbridge must not terminate, replace or reconfigure unrelated services to satisfy the one-command goal.

## Proposed capability contracts

These are ownership/semantic contracts, not implemented TypeScript interfaces:

- **Bridge repository (`bridge`)**: transactionally record bridge ownership, desired publication, revision and binding allocation. Reject stale revisions. Return an operation receipt that distinguishes durable acceptance from runtime completion.
- **Credential authority (`identity`)**: verify an established credential flow and return principal, scopes, expiry and a live revocation lease. Human sessions, agent credentials and connector credentials remain distinct. Gateway grants are a transport projection, not database records.
- **Tunnel bindings (`bridge` port, `tunnel` adapter)**: provision/observe/withdraw a host-chosen `(bridgeId, connectorId, generation, loopback endpoint)` lease. Never treat an open port or a client-provided proxy name as an authenticated binding. Fail closed if the adapter cannot confirm its owned generation.
- **Process supervisor (`runtime`)**: start an explicitly selected verified executable, report ready/failed/exited, and terminate the owned process tree. Distinguish process spawn, local listener readiness, authenticated connector binding and externally tested availability.
- **Connector control (`wire` + host/connector adapters)**: exchange versioned enrollment/status messages tied to an authenticated connector and assigned bridge. The connector approves and persists its own local destination; a server request cannot replace that destination.
- **HTTP facade (`gateway`)**: call application services using verified principals and validated inputs; project typed status/errors to HTTP. The browser cannot issue SQL, modify native config files or submit raw executable arguments.

Wire contracts carry an explicit supported version/capability envelope. Reject unsupported versions before publication. Never serialize an internal domain object or `AbortSignal` directly. frp's wire protocol belongs to the pinned native engine; these schemas do not replace it.

## Lifecycle and failure sequencing

**Startup:** acquire an application-owned instance lock -> load validated config and platform metadata -> initialize the selected identity/secret providers -> bind private management/policy listeners -> start/verify owned frps -> reconcile connector bindings -> start the application's configured cloudflared -> enable public request admission only for an authorized, current ready binding. A fresh installation without identity configuration stays local and closed. Existing unrelated cloudflared services must not be adopted, restarted or have their tokens replaced.

**Publication:** authenticated management command records desired state and revision -> host allocates a bounded private forwarding lease -> connector authenticates and claims only its assigned binding -> gateway creates/activates the corresponding fixed proxy. Stale connector generations, wrong proxy types/ports and unknown bridges are denied. An authorized registrar must not be able to publish another user's destination accidentally.

**Unpublish/revoke:** persist desired state/revision -> invalidate admission/current grant generation -> abort owned active exchanges -> withdraw/disable the binding -> report runtime completion or a concrete pending/failure state. Do not free/reassign a forwarding port until the old binding is confirmed inactive. Frp-specific per-connector session termination capabilities need proof; do not restart all users' frps to pretend one user's revocation is isolated.

**Shutdown:** close public admission -> terminate/drain active exchanges according to the explicit deadline policy -> stop this application's public ingress -> stop its owned tunnel engines -> flush bounded audit state and close storage -> release the instance lock. Forced Windows parent termination requires a proven process-tree ownership mechanism; `Bun.spawn().kill()` alone is not a verified orphan-prevention guarantee.

Reconciliation retries platform-owned configuration transitions only. Frpc's native network reconnection and the supervisor's process restart have separate ownership to avoid competing retry loops. Neither mechanism retries an application write whose outcome is unknown.

## Security gates before product implementation

1. **Identity/enrollment:** select maintained browser/agent/connector credential mechanisms and prove expiry/revocation and unattended client compatibility. Do not build OAuth/password storage in the proposed modules.
2. **Frp admission:** prove authenticated connector-to-owner/bridge/generation binding through the supported engine auth and callback mechanisms. `user`, `metas` and `run_id` are not identity merely because the callback contains them. A single shared frp token is not tenant isolation. Keep callback/admin listeners private and reject admission if policy verification is unavailable.
3. **Native runtime:** prove protected extraction, digest/version/notice handling, platform process-tree cleanup and bounded recovery on Windows. Account for the observed Defender PUA detection without automatically bypassing endpoint protection.
4. **Public cancellation:** implement a shipping cooperating-client integration if explicit cancellation is required. Keep ordinary MCP abort and prompt managed-termination completion as separate known failing requirements; do not hide them behind a green selected test run.
5. **App context:** preserve upstream authorization/Origin/CSRF/CSP semantics and reviewed application permissions. A registration and a successful MCP call do not establish arbitrary document access rights.

## Plan-model review and decisions

The review used the model configured for the `plan` role, `openai-codex/gpt-6-astra:high`. The stateless completion API accepts tiers rather than the `plan` alias; its supported `slow` tier currently resolves to exactly the same configured model and effort. No global role settings were changed. The model reviewed supplied source evidence; it did not execute tests or inspect the repository itself.

Adopted from the review:

- One package/executable with explicit host and connector composition roots.
- Pure domain/state definitions, separate lifecycle use cases, concrete adapters and a thin HTTP facade. The proposed `bridge/service.ts` owns those lifecycle use cases without adding a separate generic control framework.
- Immutable role-specific configuration and generation-fenced bindings.
- Separate credential authority, native ownership and application transaction semantics.
- Dependency-ordered vertical slices with consumer-visible acceptance proof, not folder-only milestones.

Adjusted rather than adopted blindly:

- The model recommended excluding administration from public ingress. The product explicitly needs a public authenticated console, so only private privileged/engine administration is excluded; the reviewed browser management facade may be published after authentication.
- Atomic migration of the existing proxy is accepted, but this design commit does not move working runtime code or create empty modules. The migration belongs to the first real composition slice.
- A suggested generic `domain/control/data/adapters` layering is expressed here as narrower owned modules (`bridge`, `identity`, `gateway`, `transport`, `tunnel`). Do not keep both naming schemes or add mirrored abstractions.

## Dependency-ordered implementation slices

All commands, paths and interfaces in these slices remain proposals until their implementations are exercised.

| Slice | Deliverable and dependency | Acceptance proof before advancing |
| --- | --- | --- |
| 1. Real composition and configuration | Add role selection and immutable config, then compose the existing proxy. Move it once and update every caller; introduce only the ports that concrete code needs | Existing 11 socket regressions and typecheck still pass; a real composed endpoint handles an authorized request and shuts down. No old import shim, duplicate proxy or placeholder service |
| 2. Persistent authority and owner management | Select reviewed identity/secret providers; implement metadata migrations, authenticated registration, policy revisions, credential issuance/revocation and minimal owner management | Restart preserves ownership and revocation; unauthenticated/CSRF requests fail; secret references do not expose secrets; durable state and runtime completion are reported separately |
| 3. Enrollment and authenticated tunnel bindings | Add token redemption, explicit local endpoint approval, frps admission and host-allocated generation-bound routes using the selected native engines | Concurrent enrollment cannot double-spend a one-use token; wrong owner/bridge/proxy type/port/generation is rejected; reconnect/port reuse cannot redirect an old authorized route. No public data admission before current binding confirmation |
| 4. Owned native runtime and connector executable | Supervise frps/frpc/cloudflared as appropriate to each role; verified extraction and protected local state; implement bounded restart and process-tree shutdown | Clean target machines need no Bun/Go installation; corrupt assets fail closed; port/startup failure leaves no orphan; Windows parent-kill behavior is actually exercised; no ambiguous write replay or unrelated service changes |
| 5. Packaged host-to-connector product path | Bundle the authenticated console and platform-specific artifacts; complete one-command role startup, bridge lifecycle and operator status | Packaged host and connector on different physical machines complete real MCP discovery/read/write, isolated denial, disconnect/reconnect and shutdown. Explicit cancellation needs its cooperating client. Test Claude web/Codex Cloud separately and retain unsupported/failing scenarios in release evidence |

Do not advance a security-dependent slice by installing a no-op verifier, accepting a client-supplied identity, or returning a fake cloud-ready state. If an engine cannot enforce the required admission contract, revisit the adapter/provider choice before exposing it.

## Later capabilities, not initial empty modules

OpenAPI/manifest-to-MCP conversion and application-specific adapters should be added as separate owned modules only when explicitly implemented. The axcanvas adapter must rediscover and reuse its actual registry and reviewed authorization semantics. It must preserve conflicts, durable replay, drafts and final reviewed Submit; HTTP pass-through alone does not implement that integration.

Split into independently versioned packages only when a second real consumer or independent release/API lifecycle requires it. Until then, enforce import direction within this package and keep browser-safe wire schemas separate from server-only modules.
