# axbridge module architecture

Status: module contracts, validated configuration, owner-only policy, a composed loopback HTTP gateway, durable host bridge metadata and a private scoped frp admission adapter are implemented. Production identity/credential and connector persistence, enrollment, confirmed native binding activation, supervision, console and executable dispatch remain contracts/design, not running services. `README.md` distinguishes local storage/admission checks from earlier public transport proof. No infrastructure changes are authorized by this document.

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

## Current module foundation

Use **one private Bun/TypeScript package**, with separate host/connector composition boundaries. Do not turn the module directories into workspace packages or deployable services.

```text
src/
  cli.ts                         strict role/config argument parser; no executable dispatch
  app/
    host.ts                      concrete loopback gateway start/close
    connector.ts                 connector application/session contracts
  bridge/
    model.ts                     registration, assignment, route identity
    ports.ts                     catalog, CAS repository and binding leases/controller
    policy.ts                    owner-only access and revision/generation checks
  config/
    endpoints.ts                 shared role-independent URL policy
    host.ts                      strict host config and route limits
    connector.ts                 validated locally approved connector config
  identity/
    credentials.ts               verified principal/credential and verifier contracts
  gateway/
    policy.ts                    current credential + binding -> transport grant
    server.ts                    real registry-backed MCP dispatch
  transport/
    bridge-proxy.ts              single existing streaming/cancellation implementation
  connector/
    enrollment.ts                enrollment/assignment HTTP client contract
  tunnel/
    contracts.ts                 verified frp admission and host tunnel boundaries
  runtime/
    contracts.ts                 verified native asset/process/readiness ownership
  storage/
    contracts.ts                 host/connector persistence lifetimes
    host-store.ts                real version-1 SQLite bridge metadata adapter
  secrets/
    store.ts                     protected-secret store port
  wire/
    contracts.ts                 strict version-1 management/enrollment DTO schemas
  ui/
    api.ts                       browser management API contract, not a console
test/
  bridge-proxy.test.ts
  gateway.test.ts
  host-store.test.ts
  module-contracts.test.ts
scripts/
  verify-public-tunnel.ts         explicit synthetic public transport check
  verify-host-store.ts            real isolated multi-process persistence/CAS check
```

Contracts are interfaces/types or runtime schemas, not no-op service implementations. Native adapters, persistent stores and identity providers have no permissive defaults. A `ports.ts` contains only bridge-owned external capabilities; serialized wire schemas contain no runtime handles. Do not add a service locator, generic message bus, global interfaces dump or empty future modules.

The proxy was moved once to `src/transport/bridge-proxy.ts`; every existing test/script caller was migrated and the old path removed without a shim. The actual gateway now composes that implementation.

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

## Module contracts

| Contract | Meaning and failure behavior |
| --- | --- |
| `BridgeCatalog.get` | Current read-only registration snapshot; `null` means unknown. No stale authorization cache |
| `BridgeRepository.save` | Compare-and-set revision, create starts at 1, owner/connector immutable. Conflict returns `saved: false` and changes nothing; storage failure rejects |
| `BindingRegistry.get` / `BindingLease` | Only an authenticated, confirmed current binding is returned. Missing/invalidated is unavailable even if a port is listening. Optional upstream credential lives only in the runtime lease |
| `BindingController` | Reserve a host-selected generation/port; reservation is not readiness. Withdraw invalidates first, resolves only after inactivity, and never recycles a failed withdrawal's port |
| `CredentialVerifier.verify` | Separate browser/agent/connector inputs. Invalid credentials return `null`; provider failure rejects. Network verification must be bounded. No actor/header/session label becomes identity |
| `CredentialLease` -> `BridgeGrant` | Gateway rechecks owner, purpose, capability, bridge scope, expiry and current binding after async verification. Combine credential revocation and binding invalidation; never serialize those signals |
| `ProcessSupervisor` / `NativeAssets` | Resolve verified native artifacts; engine adapter supplies a local readiness probe. Process readiness is not connector/public readiness. Stop resolves only after the owned tree exits |
| `EnrollmentClient` / `ConnectorApplication` | Host selects the token-bound identity/assignment; connector approves its local URL. Persist a secret reference, not the token/plaintext credential. Saved assignment is not restart readiness |
| `SecretStore` / stores | Secret lookup returns `null` for unknown references and rejects provider failure. No plaintext fallback. Host platform metadata and connector config remain separate from app databases |
| `ManagementApi` / wire schemas | Browser-safe DTOs only. Version is exactly 1; unexpected identity/destination/secret fields are rejected. `accepted` is not `applied`; failed receipts require an error. These declarations do not expose management endpoints |

Domain definitions contain no HTTP or SQLite implementations. Gateway consumes narrow read ports and identity verification; storage/tunnel implementations depend on their owners' contracts, not vice versa. Only composition roots select concrete providers.

Current concrete runtime entry is `startHostGateway(configuration, dependencies)`: it validates configuration, binds loopback, and serves registered MCP routes with required injected authority. It is not a native supervisor or the full axbridge launcher. Native frp protocol remains owned by the pinned engine, not these versioned HTTP DTOs.

Local contract verification exercised 17 proxy/schema tests and 7 gateway tests (the gateway subset was rerun after correcting shutdown order), plus TypeScript checking and a strict CLI-parser smoke. Test identity/binding fixtures are not production providers. No Cloudflare/frp rerun was performed for this module-only change; previous public results do not prove a production enrollment or identity integration.

## SQLite HostStore v1 design

Scope: `openHostStore(path)` implements the existing `HostStore`/`BridgeRepository` only. Use a real filesystem database, a single version-1 bridge table, parameterized prepared statements and immediate SQLite transactions. No ORM, token tables, native leases, publication orchestration or automatic application-write retries.

- Create-only uses `expectedRevision: null`; creation assigns revision 1. A missing/stale revision or duplicate creation returns `saved: false` with the committed current snapshot.
- After a matching revision is established, changing `ownerId` or `connectorId` rejects with `TypeError`. Invalid definitions/revisions also reject with `TypeError`; revision exhaustion rejects with `RangeError`. None changes data. Database errors reject as database failures, never as a CAS conflict.
- `get` reads the database on each call and returns an independent snapshot. No persisted record or snapshot contains a runtime signal or secret. Close is idempotent; reads/writes after close fail.
- An application marker and schema version identify this database. Only an empty unversioned SQLite file is initialized. Unrelated nonempty databases, unsupported versions, invalid stored records and corrupted databases fail closed without reset/recreation.
- Enable WAL only after ownership/version validation, use full commit synchronization, and bound lock acquisition to 5 seconds. Waiting for a SQLite lock is not replaying an application request. The caller supplies an app-owned local directory and filesystem permissions; this adapter does not create global state directories.
- Unit/contract tests use real temporary databases. Live verification additionally uses separate processes against the same file, including a simultaneous same-revision update and close/reopen checks. This proves persistence/concurrency, not authentication, native tunnel ownership, power-loss recovery or cloud publication.

Observed sequence: planning and this design were recorded first; the new test file then failed to load because the implementation was absent (not a claim that 15 behavioral assertions ran red). After implementation, all 15 real-database contract tests passed. The affected local suite passed 39 tests/125 assertions and type checking passed.

The live verifier started distinct writer processes (PIDs 36388 and 75384), both at revision 1. Exactly one update succeeded and one conflicted; a fresh process read the winning intent at revision 2. Process-exit/reopen also passed and the temporary database was removed. Its first attempt exposed a verifier-only disturbed-stdout bug; reading the remaining stream directly fixed that probe, after which the real scenario passed. No tunnel, private application or production identity provider was involved.

Storage records desired intent only. Saving `unpublished` does not itself terminate active access: a future lifecycle service must also invalidate bindings and finish runtime cleanup before reporting `applied`.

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
- Atomic migration of the existing proxy was accepted. The module foundation now performs that single move and migrates all callers; the earlier design-only commit did not.
- A suggested generic `domain/control/data/adapters` layering is expressed here as narrower owned modules (`bridge`, `identity`, `gateway`, `transport`, `tunnel`). Do not keep both naming schemes or add mirrored abstractions.

## Dependency-ordered implementation slices

The foundation now includes configuration, contracts and HTTP composition. Executable role dispatch and concrete authority/native/storage adapters still depend on the slices below; their behavior is not implied by an interface declaration.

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

## Scoped frp admission compatibility design

Target is pinned frp 0.72.0, with native OIDC signature/issuer/audience/expiry checks retained and an independent private HTTP admission hook. The live fixture uses maintained `jose` signing/verification and loopback discovery/JWKS documents; it is not a production OAuth/identity provider. No shared native token is used as tenant isolation.

The source calls `Login` before native auth and only later confirms a control. An allowed hook response is therefore permission, not readiness. Native post-login OIDC checks track subjects globally; the hook must additionally compare each Ping/NewWorkConn credential to its own authenticated session. See [login ordering](https://github.com/fatedier/frp/blob/v0.72.0/server/service.go) and [OIDC verifier](https://github.com/fatedier/frp/blob/v0.72.0/pkg/auth/oidc.go).

- Host-owned reservations bind a credential ID to an exact assignment. Admission rechecks current registration owner, connector, published policy revision, credential purpose/capability/bridge scope, reservation generation and TCP port. A reservation is not a confirmed `BindingLease`.
- Verify Login's token using the required `CredentialVerifier`. Replace untrusted `user` and unknown `run_id` with a server-owned namespace. Reuse an existing server-issued run ID only for the same verified credential; reject attempts to claim another credential's live run ID.
- Stamp a fresh per-login epoch into server-controlled Login metadata. Later hooks must match run ID, namespace and epoch, so delayed CloseProxy/other callbacks cannot affect the replacement control. This is native-context correlation, not a new authentication protocol.
- Permit only canonical host-derived TCP proxy names, exact ports and decimal assignment metadata. Reject shared proxy groups and unapproved types. NewUserConn checks current permission again; Ping/NewWorkConn must carry the same verified credential. Login never changes `privilege_key` or disables native validation.
- Bound pending callbacks and sessions. Failed/unavailable verification and stale/expired/revoked leases deny admission. Callback timeout must not allow a late async verifier result to install a session.
- Bind the hook to loopback, reject browser Origin and non-JSON/non-POST callbacks, cap bodies and never publish hook/admin listeners. Local privileged processes are outside this private callback boundary; it is not a public authenticated management API.
- Require all six native operations: Login, NewProxy, NewUserConn, Ping, NewWorkConn and CloseProxy, plus native HeartBeats/NewWorkConns authentication scopes. Revocation/expiry deny new admission immediately at a hook; existing raw tunnel flows depend on native heartbeat/control cleanup and the gateway's separate invalidation barrier. Do not promise atomic or instantaneous active termination from a plugin decision alone.

Observed TDD sequence: the new test file first failed to load because the implementation was absent; this is not a claim that all behavioral assertions ran red. After implementation, 13 policy/real HTTP callback regressions passed. The affected suite passed 52 tests/179 assertions and TypeScript checking passed.

Actual frps/frpc 0.72.0 processes used two scoped signed JWT identities, loopback discovery/JWKS and synthetic apps. Both owner bindings forwarded correctly. Invalid signature/expired credentials, scope/port/type/group spoofing, stale generation/reconnect, expiry/revocation and hook outage were rejected. Cross-session work-token substitution passed in a targeted rerun after correcting the probe: native config maps `poolCount=0` to 1, so the probe must consume any already A-authenticated prefill before asserting that newly B-authenticated work connections cannot serve A. See [client defaults](https://github.com/fatedier/frp/blob/v0.72.0/pkg/config/v1/client.go) and [work-pool refill](https://github.com/fatedier/frp/blob/v0.72.0/server/control.go).

Session replacement, run-ID takeover, delayed old-epoch callbacks, bounds and late verifier completion were exercised through real local HTTP hook tests; not every such case was driven through the native binary. No production provider, public WSS/OIDC composition or second physical PC was verified in this slice. Raw-flow termination relies on native cleanup/heartbeat plus the separate gateway invalidation barrier. The hook is not a native supervisor, port allocator, confirmed binding registry or enrollment service. Existing Cloudflare services and private apps were untouched; temporary native processes, credentials and configurations were cleaned up.


## Identity and protected-secret compatibility slice

Scope: select maintained client/verification components and prove Windows secret storage plus real OAuth library interoperability before implementing production authority/enrollment. Use `openid-client` 6.9.1 (MIT) for OAuth/OIDC client flows, existing `jose` 6.2.19 (MIT) for JWT verification, and `@napi-rs/keyring` 2.1.2 (MIT) for Windows Credential Manager via asynchronous N-API calls. `oidc-provider` 9.15.1 (MIT) is an isolated development-only standards implementation, not a deployed identity service. Do not author OAuth handlers or passwords.

Credential ownership: the eventual browser flow uses authorization code + PKCE and a server-owned session; agents and connectors have distinct clients/audiences/permissions. External identity is issuer-qualified. A valid signature is not an axbridge authorization or revocation check: durable credential/bridge policy and authority-owned invalidation remain required. The cloud identity vendor and operational account setup are not selected by choosing libraries. This slice does not issue platform enrollment tokens or wire a permissive verifier into the gateway.

`src/secrets/native-store.ts` now implements the existing SecretStore via `createNativeSecretStore`: Windows Credential Manager, macOS Keychain and explicitly pinned Linux Secret Service. The original Windows-only API/module was removed. Exact axbridge namespaces/references and portable 2560-byte UTF-8 limits are preserved; invalid input is rejected before entry creation, absent entries return null, and native errors propagate. Unsupported platforms and missing/locked stores fail closed without plaintext/file/memory/keyutils fallback. Same-user privileged processes are outside this protection. Tests use unique temporary entries and delete only those entries.

Acceptance sequence: first observe the missing-adapter test fail; implement the adapter; exercise native storage isolation, replacement, deletion and invalid-input failures. A separate-process live probe writes/reads/deletes a synthetic secret through the OS store, never passing it in process arguments or printing it. An actual loopback-only oidc-provider instance must serve discovery, issue resource/audience-bound JWTs via openid-client client credentials, reject invalid credentials/resources, and support introspection/revocation. Verify signatures/issuer/audience using jose and explicitly demonstrate that JWT signature verification alone is not immediate revocation. No browser-login, PKCE callback, production-provider, frp/provider composition, cloud-client or packaged-N-API compatibility claim follows from this probe. HTTP is permitted only inside the isolated loopback fixture; production HTTPS policy is unchanged.

Observed sequence: recorded scope/design before the test; the red run failed because the adapter module was absent (not behavioral assertion failures). Implemented the adapter; two real native scenarios passed. Final affected suite: 54 pass, 199 assertions; TypeScript passed. Live probe used three separate Bun workers to write/read/delete a synthetic native credential, proving persistence beyond the writer's exit and cleanup without logging the value.

The first issuer attempt reported unsupported Bun and exposed a missing fixture scope registration; its initial cleanup also masked the protocol error until shutdown ordering was fixed. The final fixture runs oidc-provider under supported Node 24.16.0, with Bun 1.4.2 driving openid-client/jose. Client discovery, resource-bound connector JWT signature/issuer/audience/subject checks, opaque agent introspection/revocation, invalid client credentials, cross-resource access, wrong audience and modified signature checks passed. Another client could still obtain a valid token after opaque-token revocation.

New compatibility constraint: oidc-provider rejects structured JWT introspection AND revocation with `unsupported_token_type`; these failures are retained as explicit negative capability results. Use opaque agent tokens when relying on issuer introspection/revocation. Native frp needs connector JWTs, so its separate platform credential state/revocation barrier is mandatory. This probe did not compose that issuer with frps or implement durable revocation. The development in-memory issuer adapter remains deliberately non-production. Browser login/PKCE completion, external provider provisioning, account persistence, locked-store failure injection and compiled Bun/N-API distribution remain unverified. No production vendor/account was selected or changed.

Official sources: [openid-client](https://github.com/panva/openid-client), [jose](https://github.com/panva/jose), [oidc-provider](https://github.com/panva/node-oidc-provider), [OS keyring](https://github.com/Brooooooklyn/keyring-node). Context7 documentation lookup was attempted but quota-limited; official upstream documentation and exact installed APIs were used instead.

## Cross-platform native storage correction (historical implementation)

User requirement supersedes the initial Windows-only scope: one `createNativeSecretStore` implementation must select Windows Credential Manager, macOS Keychain or Linux Secret Service through the existing maintained keyring binding. Remove the Windows-specific API/module rather than keeping an alias. Pin Linux entries explicitly to `secret-service`: upstream's default keyutils fallback is memory-only and is unacceptable for durable connector credentials. Missing/locked/inaccessible native storage must reject, never return missing/success or fall back to a file or memory. Headless Linux needs an independently provisioned, unlocked Secret Service and session D-Bus; this application does not install/unlock a daemon or invent an encryption key.

Preserve exact namespace/reference isolation, missing-entry semantics, native error propagation and the portable 2560-byte UTF-8 value limit on all three platforms. Native integration tests require explicit `AXBRIDGE_TEST_NATIVE_SECRETS=1` so ordinary unit runs need no desktop keychain or unlock prompts. Portable validation runs without touching a native entry. The actual multi-process verifier must run on all three OSes, with `--secrets-only` avoiding the independent Node/OAuth fixture requirement.

Acceptance: record a failing new portable adapter import before implementation; migrate every caller and remove obsolete names; run native namespace/replacement/deletion/invalid-input regressions and separate-process persistence/deletion on reachable platforms. This Windows host has no installed WSL runtime; Linux and macOS native acceptance cannot be claimed from source inspection or Windows execution. Record that limit, not fake-platform success.

Correction verification: after observing the new adapter's missing-module red, migrated all callers and removed the old Windows module/export/test filename. Three portable/native scenarios passed with explicit native opt-in (37 assertions); the actual common multi-process verifier passed on Windows with writer/reader/deleter PIDs 32496/65916/62060 and deleted its synthetic entry. Type checking passed. The independent OAuth path was not rerun for this storage-only migration. macOS/Linux actual backend behavior, locked-store failures, reboot persistence and packaged native addons remain unverified; lack of WSL was observed rather than worked around with a fake platform.

## Internal encrypted vault redesign — selected direction, not implemented

This user-requested design supersedes platform keychains as the product storage direction. Platform keychains are not required. axbridge will own one cross-platform encrypted vault per host/connector installation; no Secret Service, Keychain or Credential Manager dependency. The existing native adapter remains the current implementation until an explicit implementation cutover. Do not describe this proposal as shipped, remove working code in this design-only change, or silently migrate/delete native credentials.

### Storage and cryptography

Use a maintained standard encryption format, not a new cipher, KDF, nonce scheme or encryption protocol. Candidate: `age-encryption` 0.3.1 (BSD-3-Clause), the upstream TypeScript age implementation. Official documentation supports Bun and exposes identity generation, recipient encryption and passphrase encryption; Context7 v0.3.1 docs and exact upstream source were inspected. No dependency was installed or runtime compatibility claimed in this design turn.

Proposed private application directory, separate from executable/cache and separate for host and connector roles:

| File | Contents and ownership |
| --- | --- |
| `platform.sqlite` | Existing platform metadata; opaque credential references and policy only, never plaintext secret values or unlock material |
| `vault/key.age` | Standard age passphrase-encrypted payload containing app format version, vault ID and an age-generated private identity |
| `vault/secrets.age` | Standard age recipient-encrypted payload containing matching vault ID, format version, revision and reference/value entries |
| `vault/lock.sqlite` | Dedicated SQLite writer lock only; no secret values. Never unlink it to steal a lock |

The passphrase unlocks `key.age` once. The resulting age identity decrypts `secrets.age`; subsequent secret updates use recipient encryption without rerunning the password KDF. Whole-file encrypted replacement is appropriate for a bounded small credential store, not application documents or per-request database traffic. Application plaintext serialization is versioned data, not a new cryptographic envelope; the age library owns cryptographic encoding, randomness and verification. Validate matching vault IDs, unique references, expected schemas and supported versions before exposing any entry.

### Unlock material and unattended execution

- Default: a hidden local startup prompt; confirm the passphrase at vault creation. Do not put it in argv, URLs, logs, metadata, the executable or a plaintext sibling file. Do not silently trim/normalize an entered passphrase.
- Headless automation: an explicitly configured inherited pipe/file descriptor injects unlock material from an independently controlled deployment secret. Any future CLI spelling is a proposal until implemented. Do not default to environment variables or a persistent plaintext unlock file.
- A single command can launch and prompt. Secure unattended restart cannot derive its only protection from secrets stored alongside the ciphertext: it requires an external trust root or intentionally weaker file-permission-only protection. This design selects external injection rather than claiming both no external key and meaningful encrypted-at-rest protection.
- Keep the unlocked identity and necessary plaintext only for the owning process lifetime; release the passphrase references after unlock. JavaScript strings/GC do not provide guaranteed zeroization, nor does encryption protect a compromised running process or same-user privileged code.
- Wrong passphrase, malformed/truncated ciphertext, missing half of a vault, unsupported version or mismatched vault ID fails closed; never initialize an empty vault as recovery. Creation and opening are separate operations.

Upstream scrypt passphrase handling supplies the KDF/salt and rejects work factors above 20. That ceiling is not proof of acceptable memory/latency: measure defaults and worst accepted inputs before selecting a release dependency. Do not copy the low work factor in a documentation example or implement a custom header/KDF parser to bypass checks.

### API and lifecycle

Proposed `src/secrets/vault.ts`: explicit `createVault(...)` and `openVault(...)`, returning an unlocked object implementing the existing `SecretStore` plus an idempotent asynchronous `close()`. The existing get/set/delete contract stays intact: null means an absent reference in a valid unlocked vault, not a locked/missing/unreadable store. Calls after close/fault reject. References are opaque keys, never filesystem paths. Retain current reference/value validation and add an aggregate plaintext/ciphertext size bound (initial proposal: 1 MiB plaintext, at most 1024 entries); enforce bounds before expensive work and before serialization/commit.

Acquire a dedicated `BEGIN IMMEDIATE` SQLite writer lock for the open vault's lifetime, with bounded/zero contention wait and a single in-process operation queue. A second owner fails explicitly; do not use PID/TTL lock stealing. A process crash must release the SQLite lock through the OS while preserving the database pathname. SQLite is already part of the selected Bun runtime; this lock database must not be the application metadata database. Prove this arrangement with separate processes before runtime adoption.

Mutations serialize: validate candidate snapshot -> encrypt -> exclusively create a random sibling temporary file -> write and sync -> atomically replace the ciphertext on the same filesystem -> complete supported durability barriers -> publish the new in-memory snapshot -> resolve. No plaintext temporary files. Before replacement, failure preserves the prior snapshot. If replacement may have happened but durability completion fails, report an indeterminate commit, fault the vault and require reopen/reconciliation; do not pretend the old snapshot is authoritative or automatically retry. Windows rename/ACL/durability behavior requires actual proof, not POSIX assumptions.

Close rejects new work, waits for the current bounded mutation to settle, discards owned plaintext/key references and releases the lock. The composition root must separately stop credential-using connector/gateway activity and release its own credential copies. Closing a vault is not server-side credential revocation and cannot retract strings already returned to consumers.

Native engine credential handoff remains a separate runtime integration gate. The vault API must not lead consumers to put unlock material in frpc/cloudflared argv, logs or configuration. Prove each engine's supported credential input and any bounded protected temporary-artifact lifecycle explicitly; encrypted persistence alone does not establish safe runtime secret delivery.

Keep the directory private: POSIX 0700/0600 as applicable, Windows owner-restricted ACLs rather than assuming chmod enforces them. Refuse symlink/redirection into unapproved paths and unsafe ownership/permissions. Cross-platform storage does not remove OS-specific filesystem security requirements. Explicit creation may leave an incomplete new directory after a crash; opening must report it, not silently recreate it.

### Recovery and threat boundaries

Changing the unlock passphrase re-encrypts `key.age` using the same atomic replacement procedure; it does not require re-encrypting all entries. Rotating the actual data identity is a different, explicitly coordinated operation and is not implied by password change. An encrypted backup contains a consistent `key.age`/`secrets.age` pair taken under the vault lock. Losing the passphrase without an independently protected recovery copy is unrecoverable; the fallback is upstream credential revocation and re-enrollment, not a backdoor.

Old backups can still decrypt with their old passphrase, and authenticated encryption does not prevent restoring an older valid file pair. Revisions help normal consistency but are not anti-rollback without an independent trusted anchor. Durable issuer/platform revocation policy remains authoritative outside this vault; restoring old connector tokens must not revive revoked access. File encryption is not sender authentication, OS access isolation, document authorization or live credential revocation. No automatic cloud backup or secret export endpoint is introduced.

### Implementation gates and cutover

1. Prove the pinned library under Bun: cross-process reopen, standard age interoperability, wrong passphrase, changed/truncated ciphertext, Unicode input and bounded KDF behavior. Do not implement cryptography to fill an incompatibility.
2. Write/observe failing vault regressions, then implement open/create/get/set/delete/close, bounded serialized operations and immutable validated snapshots.
3. Exercise actual separate-process lock contention, forced-writer death, crash stages around replacement, indeterminate commit handling, disk/permission failures, password change and consistent encrypted backup/reopen. Search only synthetic fixture files for known synthetic plaintext markers, never user data.
4. Verify filesystem permissions, replacement and process recovery on Windows, macOS and Linux. No platform-specific secret daemon should be needed. Distinguish functional reopen from measured power-loss durability.
5. Migrate all callers to the internal vault and remove the native adapter, native-only tests and `@napi-rs/keyring` dependency in one implementation cutover. No dual-backend fallback, alias or automatic keychain enumeration/deletion. Existing real credentials, if any, need an explicitly authorized migration or re-enrollment; current synthetic test evidence is not permission to inspect them.

This turn updates design only. No new credential files, passphrases, runtime provider, vault implementation, native credential changes or additional live-platform verification were produced.

References: [age-encryption v0.3.1](https://github.com/FiloSottile/typage/tree/v0.3.1), [passphrase handling and work-factor ceiling](https://github.com/FiloSottile/typage/blob/v0.3.1/lib/recipients.ts), [age file format](https://age-encryption.org/v1).

