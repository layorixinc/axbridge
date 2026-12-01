# axbridge module architecture

Status: module contracts, validated configuration, owner-only gateway policy, fixed-upstream streaming/cancellation, durable bridge metadata, an internal encrypted vault, scoped frp admission and durable JWT credential verification/revocation are implemented. Production issuer provisioning, browser login, connector enrollment/registration, confirmed native binding activation, supervision, console and executable dispatch remain integration/design work, not a deployed product. `README.md` distinguishes local component proof from earlier public transport evidence. No infrastructure changes are authorized by this document.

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


## Identity component compatibility

Maintained components: openid-client 6.9.1 and jose 6.2.19; development-only oidc-provider 9.15.1 runs under supported Node 24.16.0, not unsupported Bun. Its discovery/client-credentials flows are driven by Bun. The compatibility fixture now persists its two synthetic client secrets in the internal encrypted vault, closes/reopens it and supplies the recovered credentials to the actual OAuth clients. No OS keychain backend remains.

Observed capabilities: resource-bound connector JWT issuance and signature/issuer/audience/subject verification; opaque agent introspection/revocation; rejection of invalid credentials, cross-client resources, wrong audience and modified signatures. Another client remains able to obtain a token after opaque-token revocation. Structured JWT introspection/revocation returns `unsupported_token_type`; durable axbridge credential policy and revocation signals remain mandatory. The in-memory issuer adapter is intentionally development-only.

This is not a production identity service, browser authorization-code/PKCE callback, hosted-client proof, issuer/frps composition or durable credential authority. Choosing libraries does not select/provision a cloud identity account. The earlier native keyring experiments are historical; the native adapter/dependency/tests were removed without inspecting or migrating existing user credentials.

## Internal encrypted vault

Implemented `src/secrets/vault.ts`: `createVault({ directory, passphrase })`, `openVault(...)`, `get`, `set`, `delete`, `changePassphrase`, `backup(newDirectory)` and idempotent asynchronous `close`. It implements the existing SecretStore. Creation never overwrites an existing directory; missing/corrupt/incomplete stores are never silently recreated. Closing drains already accepted operations, rejects new ones, clears owned plaintext/key references and releases the lock.

The absolute application-owned directory contains `key.age` (passphrase-encrypted version/vault ID/generated age identity), `secrets.age` (recipient-encrypted version/vault ID/revision/reference-value entries), and a dedicated `lock.sqlite` with an application marker/version. Platform metadata remains in the separate existing HostStore. No plaintext secret values, passphrase or data identity are stored in SQLite. Opaque references are not paths; duplicate references, mixed vault IDs, future formats and invalid snapshots reject.

Encryption is the standard age format through pinned age-encryption 0.3.1 (BSD-3-Clause), not custom cryptography. Key wrapping/unlocking runs in disposable worker threads, serialized process-wide with a 30-second deadline. The library supplies randomness, KDF/salt, file encryption and verification. Its maximum accepted scrypt work factor is 20. Actual standalone measurements on Windows/Bun 1.4.2: default encryption 526 ms/323344 KiB peak RSS; combined default encrypt/decrypt process peaked at 587048 KiB; factor-20 encryption 2112 ms/1103572 KiB. These are observations, not portable resource guarantees; deployment needs memory for the worst accepted KDF. Data mutations do not repeat the KDF.

Bounds: 4096 UTF-8 bytes per passphrase, 256 characters per reference, 2560 UTF-8 bytes per nonempty secret, 1024 entries, 1 MiB serialized plaintext, bounded ciphertext/key-file sizes and 32 queued operations per vault. No input trimming/normalization. All mutations use validated candidate snapshots and serialized operations; reads cannot observe partial updates. Identical set and absent delete do not rewrite data.

The SQLite `BEGIN IMMEDIATE` writer lock is held for the open vault lifetime. A second process fails before unlocking; there is no PID/TTL lock stealing or lock-file unlink. SQLite crash cleanup releases the lock. The lock database refuses unrelated/unsupported schemas. Cross-process contention and forced-owner termination were exercised, not inferred.

Mutations encrypt first, exclusively create a random encrypted sibling temporary file, flush it, validate private file ownership/permissions, rename on the same filesystem, complete supported barriers, then publish the memory snapshot. Before replacement failures preserve the old snapshot. An attempted replacement with an uncertain result throws `VaultCommitIndeterminateError`, faults access and requires close/reopen; it does not retry or return a fake old value. Failed operations preserve their primary error even if temporary cleanup also fails. Abrupt death can leave encrypted temporary artifacts; they contain no plaintext, are not adopted as committed state and are not silently replayed.

POSIX directories/files use private modes and current-user ownership checks; Windows creates an explicit owner-only inherited DACL and validates directory/file ACLs using the system Windows PowerShell via a paths-only stdin pipe. No passphrase/token reaches PowerShell. Links, redirected directories and hardlinked files are rejected. Existing permissions are not repaired silently. This is filesystem access control, not a keychain dependency. POSIX directory fsync is required; Windows flushes files before/after replacement because Node/Bun cannot flush directory handles. No power-loss durability or protection against malicious same-user/running-process access is claimed.

Changing the passphrase atomically rewraps `key.age`; data ciphertext need not change. `backup` creates a new private encrypted snapshot under the vault queue/lock; it does not export plaintext or overwrite an existing destination. Password change is not data-identity rotation, does not invalidate old encrypted backups and does not provide anti-rollback. Lost unlock material is unrecoverable without an independently protected backup; durable issuer/platform revocation must still reject restored old credentials.

The API requires caller-supplied unlock material; the compatibility workers use anonymous stdin, never argv/environment/logs. A production hidden prompt, configured inherited-FD startup integration and runnable host/connector launcher remain composition work, not a newly claimed CLI. Secure unattended restart requires an external trust root, never a plaintext key beside the vault. JavaScript/GC does not guarantee zeroization or recall copies already returned. Native-engine credential handoff and stopping active credential users are separate composition gates; closing a vault is not server-side revocation.

### Observed implementation sequence and limits

Planning/design and the maintained-library probe preceded the missing-module red run (not a claim that behavioral assertions ran red). Initial vault scenarios went green, then format/capacity edge regressions were added. Final local suite: 61 passed, 1 POSIX-only test skipped on Windows, 0 failed, 233 assertions; TypeScript passed. The native adapter, native-only tests and @napi-rs/keyring dependency were removed; no existing keychain entries were enumerated/deleted.

`scripts/verify-vault.ts` exercised real independent Bun processes: reader PID 69020, lock holder 72356; contention rejected, forced holder termination released the lock and reopen retained data. Child-local filesystem fault injection exercised actual file operations around pre-replacement/post-replacement process exits, precommit IO errors and post-replacement indeterminate errors. This is not simulated power loss or an actual full-disk experiment. An independent Go age 1.3.2 CLI decrypted the vault payload, and Bun reopened a payload encrypted by that CLI; private identities/plaintext traveled over anonymous pipes only. Synthetic markers were absent from vault artifacts. On Windows, adding Everyone-read access to the synthetic data file caused open to reject. OAuth clients successfully used secrets recovered after vault reopen.

All verification used temporary synthetic data, encrypted fixtures and owned test processes. Existing Cloudflare services/private app data were untouched. macOS/Linux filesystem execution, real reboot/power loss, full-disk exhaustion and packaged worker/Windows-ACL-tool distribution remain unverified. No OS secret daemon is required by the new implementation.

References: [age-encryption v0.3.1](https://github.com/FiloSottile/typage/tree/v0.3.1), [upstream passphrase work-factor bound](https://github.com/FiloSottile/typage/blob/v0.3.1/lib/recipients.ts), [age file format](https://age-encryption.org/v1).

## Durable credential authority

Implemented bounded slice: JWT agent/connector credentials, not an OAuth issuer, browser session/login, enrollment endpoint or opaque-token introspection provider. Verification uses maintained jose 6.2.19, now a runtime dependency. The earlier opaque-agent compatibility probe remains separate; this verifier fails closed for unsupported browser/opaque credentials.

Identity owns immutable credential definitions and a catalog port; storage owns a separate versioned SQLite adapter using the existing host-store conventions (filesystem-only, application marker, immediate initialization, WAL/FULL, bounded lock wait, no resets). A record binds host-assigned credential ID, trusted token issuer/subject/jti, credential use, exact audience, host-selected issuer-qualified owner, bridge IDs, capabilities and expiry. Only revocation may change; tightening scope or replacing identity requires revoking and registering a new credential. IDs and issuer/subject/jti are unique forever, including revoked rows. No plaintext token/private key/passphrase column and no public management API are introduced.

Principal IDs are derived unambiguously from the host-owned owner issuer/subject pair, not from a model-supplied actor or token owner claim. JWT subjects may represent service clients rather than human owners; the catalog supplies that reviewed mapping. Issuer-qualified owner IDs must be used when registering actual bridges. Token scopes may narrow catalog capabilities, never widen them. Bridge scope comes only from catalog metadata.

Trust configuration pins use, issuer, distinct purpose audience, JWKS URL, asymmetric algorithm allowlist and `at+jwt` type. Require issuer/subject/jti/iat/exp, reject invalid/expired/not-yet-valid or multi-purpose-audience tokens and recheck current catalog state after async cryptographic verification. Require HTTPS without URL credentials/fragments; plain HTTP is allowed only for explicit literal-loopback fixtures. No token-selected jku/discovery/destination or redirect following. Bound token size, concurrent verifications, JWKS body/keys/timeouts/cache and live leases; authority close cancels fetches and cannot admit a late result.

Local authority revocation commits the durable flag before aborting all matching live leases, before returning. Credential expiry is the earlier of token and catalog expiry. Repeated verification reuses a bounded authority-owned signal for credential ID + expiry, never a plaintext token cache. A bounded periodic sweep rechecks active catalog records and expiry; same-catalog/out-of-process revocation is observed within the configured sweep interval plus scheduling/load, not instant globally. Catalog failure or authority close invalidates live leases. Revocation is sticky across restart and never removes another credential's signal.

Inject the concrete authority through the existing CredentialVerifier port into the gateway and private frp hooks. No permissive fallback or global credential flag. Gateway leases terminate owned active exchanges; native frp raw-flow termination still depends on heartbeat/control cleanup, so plugin rejection alone is not instantaneous active revocation. Existing public Cloudflare cancellation limitations remain.

Concrete modules: `src/identity/records.ts` owns record validation, issuer-qualified principal IDs and the catalog port; `src/storage/credential-store.ts` implements `openCredentialStore(path)`; `src/identity/authority.ts` implements `createCredentialAuthority(options)`. Catalog registration is a trusted host-library operation, not an exposed management endpoint. Callers provide host-assigned credential IDs, immutable reviewed policy and explicit trust configuration; private tokens/signing keys remain outside this catalog.

### Observed authority verification and limits

The new catalog/verifier test first failed to load because the implementation modules did not exist; this is not a claim that all behavioral assertions ran red. After implementation, 10 new authority scenarios passed. The final affected authority/gateway/admission run passed 30 tests/145 assertions with no failures, and TypeScript checking passed. The previously recorded vault-wide suite is historical and was not rerun for this identity-only change.

`scripts/verify-credential-authority.ts` used real signed JWTs, an isolated HTTP JWKS server and the composed gateway. Wrong owner (despite a forged actor claim/header), purpose, bridge and capability were rejected with zero upstream contacts/mutations; the owner write committed exactly once. Local revocation aborted the owned upstream stream and spared another credential (the local flow test recorded 3 ms, not a production SLA). Independent revoker PID 70888 changed the same SQLite catalog; the running authority observed it and stopped that credential's stream. Catalog expiry and store loss stopped active upstream access; unavailable verification returned 503, never anonymous fallback. Fresh process PID 74756 reopened the catalog and rejected the still-cryptographically-valid revoked owner token. Synthetic full JWT strings were absent from its metadata artifacts.

`scripts/verify-frp-admission.ts` now injects this real authority and SQLite catalog instead of its old test-only record verifier. Native frps PID 15620 and frpc PIDs 74032/9988 initially forwarded their proper owner apps. All seven scenarios passed: invalid credentials, forged scope/port/type/group, cross-session token substitution, stale generation/reconnect, expiry, durable revocation and hook outage. Native OIDC signature/issuer/audience/expiry validation remained enabled. The expired-token case has an actual registered catalog record, so unknown-credential denial cannot explain its result.

Defaults: 500 ms active-record sweep, 1024 live credential+expiry signals and 32 pending verifications. JWKS retrieval is pinned, redirect-free, limited to 64 KiB/64 keys and a 2-second timeout; caches have a 60-second maximum age and 5-second missing-key cooldown. Cached public keys can remain usable during issuer outage/rotation; local catalog revocation is checked independently. Tokens are bounded to 16 KiB and scope to 4096 characters. Local authority revocation commits before signalling; external catalog writes and expiry signals are observed on sweep plus scheduling/load, not a hard global real-time guarantee. Gateway request deadlines/expiry checks and frp callback/heartbeat checks remain independent barriers.

Catalog identity/policy is create-only and revocation is irreversible through this API. Restoring or maliciously editing an old database is not protected by an independent anti-rollback anchor; the application must protect its state directory, as with HostStore. A caller cannot safely change grants by editing rows. This slice does not authorize model-provided owner IDs, add a public credential-management route, select/provision a production identity account, implement browser sessions or wire host startup/vault unlock. Enrollment follows this authority slice.

The catalog currently binds a concrete token jti, not an automatically refreshed OAuth grant. A refreshed token with a new jti is denied until a trusted issuer/enrollment path explicitly registers new metadata; native credential replacement also needs reviewed reservation/session rebinding. Automatic refresh/rotation is not implemented or silently authorized by matching a subject alone.

All new runtime proof used Windows x64/Bun 1.4.2, temporary databases, synthetic identities and loopback apps on one PC. No new Cloudflare/public HTTPS, cross-PC NAT, hosted Claude/Codex, macOS/Linux authority runtime or full native lifecycle proof was performed. Native raw-flow cleanup still depends on heartbeat/control termination. Earlier transparent-public-cancellation limitations remain unchanged. Fixtures, native processes and downloaded test engines were cleaned up.

Documentation evidence: Context7 served jose v6.2.13 as the closest indexed version to installed 6.2.19; the installed public JWKS/custom-fetch types were also inspected.

