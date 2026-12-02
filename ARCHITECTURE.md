# axbridge module architecture

Status: owner-only publication, metadata/vault/JWT policy, embedded Better Auth/SQLite, enrollment/renewal and native bindings compose into a runnable Windows/Bun host and connector. Public/second-PC read/write/SSE and bounded recovery proofs remain recorded. Actual Claude web and ChatGPT Plugins completed owner OAuth and real MCP writes/reads against disposable data. A subsequent actual-client lifecycle scenario verified server-side cancellation, new connections and fresh requests after 503/native loss, scheduled renewal, scoped client revocation and terminal unpublish without write replay. Claude retained an interrupted call's running indicator for minutes and required manual turn replacement; transparent hosted recovery is not accepted. Codex Cloud execution, persistent operation, full management UI, multi-user isolation, other launcher/network profiles and shipping packaging remain separate gates. Enrollment/published intent never implies ready. No infrastructure changes are authorized by this document.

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

One private Bun/TypeScript package; separate host/connector composition boundaries, not workspace packages or independent microservices.

```text
src/
  main.ts                        actual development dispatcher; fail-closed Windows platform gate
  cli.ts                         strict role/config/init/input-channel parser
  cli/                           bounded stdin plus native no-echo console/keyboard input
  app/                           host/connector runners, private fixed-route facade and state gates
  bridge/                        registration/policy/ports, publication service and journal contract
  config/                        strict launcher/role config and URL/issuer/path policy
  identity/
    credentials.ts               lease/verifier port
    records.ts                   immutable policy and issuer-qualified principals
    authority.ts                 pinned issuer evidence + current policy/revocation
  gateway/                       registry-backed dispatch, lease adaptation and private owner facade
  transport/bridge-proxy.ts       fixed-upstream streaming/cancellation
  connector/
    enrollment.ts                implemented HTTP client port, no fake assignment endpoint
    enrollment-records.ts        operation/issuer-client schemas and repository port
    issuer.ts                    protected OIDC registration/management adapter
    enrollment-service.ts        owner grant, one-use redemption, renewal/revocation
    enrollment-server.ts         bounded bearer-only loopback HTTP API
    client.ts                    local consent, enrollment and renewal
  tunnel/                        native frp admission policy/private HTTP hooks
  runtime/                       verified release cache, process supervision and Windows Job Objects
  storage/
    contracts.ts                 persistence lifetimes
    host-store.ts                SQLite v2 bridge metadata and atomic command migration
    publications.ts              same-transaction receipts, worker lock and interrupted outcomes
    credential-store.ts          version-2 credentials + enrollment catalog
    enrollments.ts               same-transaction registration state machine
    connector-store.ts           config/credential as one encrypted CAS entry
  secrets/                       vault, private filesystem and key workers
  wire/contracts.ts              strict version-1 DTOs and safe bundle decoder
  ui/api.ts                      browser API contract, not a console
test/                            isolated contract/security/recovery regressions
scripts/
  verify-enrollment.ts            actual issuer, concurrent processes, vault/restart/renewal
  verify-credential-authority.ts  gateway and independent revocation/restart
  verify-frp-admission.ts         native OIDC/admission compatibility
  verify-native-lifecycle.ts      owner HTTP commands, real frp/gateway and interrupted-worker restart
  verify-vault.ts                 process/crash/ACL/independent age checks
  verify-identity-compatibility.ts maintained token-format compatibility
  verify-public-tunnel.ts         explicit synthetic public transport proof
  verify-host-store.ts            multi-process persistence/CAS
  fixtures/                      development-only maintained Node issuers
```

Ports/schemas are not fake service implementations. No permissive provider defaults, service locator or generic bus. Wire DTOs contain no runtime handles. Connector metadata reads omit secrets; closing its adapter does not close the caller-owned vault.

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

The owner console may be published at `axbridge.axsdk.ai` only after browser authentication/policy/CSRF review. Initial vault/identity bootstrap, engine administration and frp callback listeners stay private. Authenticated owner management and capability-authenticated connector redemption are different: they may receive explicit HTTPS ingress after application composition/review, never an automatic public route from a fresh config. Localhost alone is not authentication; this slice only starts isolated loopback listeners.

The current shared cloudflared Windows service is not owned by axbridge. A future managed-ingress mode needs an explicitly provisioned application-owned tunnel/credential. Existing external ingress may be observed and used as configured, but axbridge must not terminate, replace or reconfigure unrelated services to satisfy the one-command goal.

## Module contracts

| Contract | Meaning and failure behavior |
| --- | --- |
| `BridgeCatalog.get` | Current read-only registration snapshot; `null` means unknown. No stale authorization cache |
| `BridgeRepository.save` | Compare-and-set revision, create starts at 1, owner/connector immutable. Conflict returns `saved: false` and changes nothing; storage failure rejects |
| `BindingRegistry.get` / `BindingLease` | Only an authenticated, confirmed current binding is returned. Missing/invalidated is unavailable even if a port is listening. Optional upstream credential lives only in the runtime lease |
| `BindingController` | Reserve a host-selected generation/port; reservation is not readiness. Synchronous invalidate aborts access and returns the captured assignment. Withdraw resolves only after inactivity and never recycles a failed withdrawal's port |
| `CredentialVerifier.verify` | Separate browser/agent/connector inputs. Invalid credentials return `null`; provider failure rejects. Network verification must be bounded. No actor/header/session label becomes identity |
| `CredentialLease` -> `BridgeGrant` | Gateway rechecks owner, purpose, capability, bridge scope, expiry and current binding after async verification. Combine credential revocation and binding invalidation; never serialize those signals |
| `ProcessSupervisor` / `NativeAssets` | Resolve verified native artifacts; engine adapter supplies a local readiness probe. Process readiness is not connector/public readiness. Stop resolves only after the owned tree exits |
| `EnrollmentClient` / `ConnectorApplication` | Host selects the token-bound identity/assignment; connector approves its local URL. Persist a secret reference, not the token/plaintext credential. Saved assignment is not restart readiness |
| `SecretStore` / stores | Secret lookup returns `null` for unknown references and rejects provider failure. No plaintext fallback. Host platform metadata and connector config remain separate from app databases |
| `ManagementApi` / wire schemas | Browser-safe DTOs only. Version is exactly 1; unexpected identity/destination/secret fields are rejected. `accepted` is not `applied`; failed receipts require an error. These declarations do not expose management endpoints |
| `PublicationRepository` / service | Atomic policy+receipt commit; owner/request replay; synchronous access invalidation before acknowledgement; persisted native completion/failure. The private bearer facade does not implement browser login |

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

Bounds: 4096 UTF-8 bytes per passphrase, 256 characters per reference, 64 KiB per secret (raised for OAuth/config bundles), 1024 entries, 1 MiB serialized plaintext, bounded ciphertext/key files and 32 queued operations per vault. No trimming/normalization. Validated mutations serialize; `compareAndSet` atomically creates/replaces a connector registration and rejects stale snapshots. Identical set and absent delete do not rewrite data.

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

The verifier still requires a registered jti. Connector renewal now inspects issuer evidence, matches an active stable enrolled client/subject/owner/bridge grant, and atomically registers the new jti while revoking the old one. Subject matching alone never authorizes renewal; revoked grants/jtis cannot be revived. Other OAuth grant types and native reservation/control rebinding remain separate.

All new runtime proof used Windows x64/Bun 1.4.2, temporary databases, synthetic identities and loopback apps on one PC. No new Cloudflare/public HTTPS, cross-PC NAT, hosted Claude/Codex, macOS/Linux authority runtime or full native lifecycle proof was performed. Native raw-flow cleanup still depends on heartbeat/control termination. Earlier transparent-public-cancellation limitations remain unchanged. Fixtures, native processes and downloaded test engines were cleaned up.

Documentation evidence: Context7 served jose v6.2.13 as the closest indexed version to installed 6.2.19; the installed public JWKS/custom-fetch types were also inspected.

## Connector enrollment

Implemented registered-not-ready path through maintained openid-client 6.9.1 (runtime dependency): protected DCR/RFC7591, Client Credentials, discovery and RFC7592 management. The compatible profile requires same-origin HTTPS endpoints, management tokens and scoped at+jwt tokens with stable client_id/subject, unique jti and exact connector audience. Initial/management tokens live only in the host vault. Node oidc-provider 9.15.1 is a development-only proof issuer; no production account is provisioned. Unsupported profiles fail, never fall back.

Owner management calls require the existing real agent verifier, bridge:manage capability, bridge scope and exact bridge owner. Only request correlation ID, bridge ID and a bounded TTL are accepted; no owner, connector ID, issuer, destination or credential definition is caller-selectable. Reject browser Origin/cookie authentication for this initial bearer-only API. Public redeem accepts an explicit one-use capability token, never in a URL, and does not accept a local destination.

Provisioning starts with a durable operation/connector-slot reservation before external effects. Provider client metadata is recorded durably and management material protected as soon as returned. Unknown external outcomes become indeterminate, not successful and not blindly retried. The token is generated from 32 random bytes and only its SHA-256 hash is persisted. An issued invitation binds creator credential/expiry, issuer-qualified owner, bridge revision, host connector slot, grant deadline, public issuer client metadata and encrypted bundle reference. Redeem rechecks creator/bridge state after secret reads, then atomically consumes the invitation and registers the connector credential in the same credential SQLite database. Schema migration preserves existing version-1 credentials. Concurrent/repeated redemption has exactly one winner, including across process restart. No raw invitation/client secret/JWT is stored in metadata.

Connector registrations bind stable provider client ID/subject and owner/bridge to the current registered JWT. Fresh JWT inspection is evidence only, not authorization: renewal also requires the active durable connector registration, matching client/issuer/audience and nonrevoked current catalog policy, and is bounded by its grant deadline. New jti registration, old-token revocation and current-pointer replacement are atomic. Previously revoked jtis and revoked connector grants cannot be revived. Native reservation/control rebinding follows later; renewal returns registered, never ready.

The connector validates an explicit approved loopback endpoint before any HTTP request. Server responses cannot change it. Store configuration and its secret bundle as one encrypted vault entry using a compare-and-set operation, preventing dangling references or local concurrent overwrite. Vault per-value capacity becomes 64 KiB for bounded OAuth/config bundles; aggregate 1 MiB and queue limits remain. Metadata returned by ConnectorStore never contains secrets. Failed local persistence attempts authenticated self-abandon; uncertain cleanup is reported, never claimed successful. Enrollment response loss requires owner reconciliation/revocation, not a second successful redeem.

Implement owner status/revocation and connector self-abandon. Local connector revocation atomically revokes catalog access before upstream client cleanup; provider cleanup status is explicit and does not undo local revocation. A revoked slot may be explicitly reenrolled; older provider clients cannot match the new active registration. Do not infer a ready binding, allocate forwarding ports or implement fake connect/assignment methods.

The new test first failed because implementation modules were absent, not because all behavioral assertions ran red. Real-catalog/service regressions went green, followed by full regressions and the actual protected issuer/vault/process proof below.

### Enrollment observations and operational limits

The maintained issuer ran as Node PID 23116; unprotected registration was denied. Independent Bun processes 36848/70176 raced one invitation and exactly one committed. Owner cleanup actually deleted that issuer client. Proper enrollment preserved the approved loopback URL and atomically persisted its credential/config. Independent process 74648 reopened the vault, obtained/registered a fresh JWT and revoked the old token. Host/API/catalog/vault restart retained spent-token denial and approved credentials. Owner revocation invalidated the signal, rejected an already-issued fresh token and prevented further provider issuance after real client deletion.

The real provider then created a client and dropped its registration response. The host recorded indeterminate, refused replay of the request ID and did not claim success. The provider creation counter advanced once. Owner local revocation succeeded while issuer cleanup correctly remained unknown. A process crash may leave provisioning pending: owners must inspect/reconcile/revoke it, not assume automatic resumption. Lost redeem responses likewise require owner reconciliation; spent tokens never redeliver client secrets.

Schema version 2 migrates version-1 credential grants/revocations without reset. Ticket consumption, credential insertion, renewal pointer updates and old-token revocation share one immediate SQLite transaction. Only capability hashes, references and public policy/client metadata are stored there. Connector config/secrets are one encrypted CAS value. The verifier found no raw invite/JWT/client secret/passphrase in its own synthetic artifacts.

Full regression run: 83 passed, 1 failed and 1 POSIX-only skip across 85 cases. The failure exposed `enrollmentToken` incorrectly used for the existing client request DTO's `token`; the mapping was fixed without changing the DTO. The failing case passed in a targeted rerun (1 pass/4 assertions), TypeScript passed and the complete real verifier passed on the final concrete client. The other 83 already-passing cases were not rerun just to print a clean total: 84 distinct cases passed across those runs, not a claimed second full-suite run.

Failed local registration persistence attempts authenticated self-abandon and reports revoked/unknown explicitly. Provider cleanup status and local-secret cleanup are distinct; revocation commits before external cleanup. Renewal persistence conflicts reject without silent overwrite or application-write replay. Interrupted/provisioning, failed, expired or indeterminate operations never imply tunnel readiness.

Bearer-only owner APIs reject browser Origin/cookies and require manage scope, bridge scope and owner mapping. Capabilities travel in Authorization, not URLs/body; no local endpoint goes to the host. Bounds, timeouts and redirect restrictions apply. The proof was Windows/Bun with a maintained Node issuer and synthetic loopback fixtures only; localhost:5555 was consent metadata and was neither contacted nor published. Temporary state/processes were removed. Public TLS/account setup, cross-PC/hosted clients, browser/opaque-token enrollment, packaged unlock/launcher and native binding/start/rebind remain unverified. Provider client-secret rotation is not implemented; its expiry/rejection is an explicit renewal failure, not permission to mint a substitute.

## Confirmed native binding lifecycle contract

This slice owns pinned frps/frpc processes, not the existing Cloudflare service. A private release cache verifies executable hashes and notices before every launch. Windows children start suspended inside a kill-on-close Job Object; a stdin lifetime pipe makes host death close that job. No process-name based termination.

Reservations bind the current connector credential, bridge revision, fresh generation and one bounded loopback port. Hook approval is admission only. Readiness additionally requires the native proxy to be online and a nonce probe answered by a secret-protected connector relay, never by the user's application. The relay forwards only its locally approved endpoint. A private authenticated control API returns assignments and status; composition behind public TLS is a separate deployment gate.

Invalidation aborts gateway leases before cleanup. Withdrawal denies native admission immediately and quarantines the port until its native listener is closed. Failure never returns the port to the pool. Credential replacement requires explicit stop, withdrawal and a new reservation/generation; no writes are replayed. Connector/host shutdown and process failure must revoke ready leases. Polling detects silent transport loss; no claim of instantaneous network-failure detection.

### Native lifecycle observations and limits

The red-first tests failed on absent implementation imports; behavioral assertions were subsequently exercised green. Targeted runtime/binding/admission regressions passed: 19 cases, 74 assertions. TypeScript passed. A real Windows forced-parent-kill test confirmed the owned listener closed while an unrelated listener remained accessible. Job assignment uses the Windows 10+ process-creation job-list attribute, avoiding a running or suspended unowned-child window.

The live verifier ran real frps/frpc 0.72.0 with synthetic signed JWTs, the durable credential authority, encrypted connector records and a temporary app through the real gateway. Readiness probes made zero app calls. A write committed once; anonymous access was denied. Credential replacement aborted the old stream and used a newer generation without replay. Unpublish denied mutation and released the native port. frps loss invalidated access. Restart retained monotonically increasing generations but no ready flag; connector shutdown removed access. Credential expiry invalidated the new binding. Temporary processes/state were cleaned up.

Reproduce with `bun scripts/verify-native-lifecycle.ts --frp-dir /absolute/path/to/verified/frp_0.72.0_release`. The release archive used for this Windows proof matched upstream SHA-256 `5197c1b69564089cdc229fc1260a0e25db1e722b1b7db45fe1542c3c43edf9ae`. The verifier derives executable test-manifest hashes from that supplied directory; production packaging still needs its own reviewed pinned manifest/signing.

New control endpoints are private bearer-only HTTP components, not automatically public routes. They reject browser Origin/cookies and bind credential/owner/bridge/revision/generation/port; HTTPS deployment composition and actual second-PC/hosted-client compatibility remain unverified. POSIX normal process-group shutdown is implemented but forced-parent cleanup is not established. Native logs are discarded, not retained unboundedly. Native credential/config files are owner-only and removed on orderly shutdown; forced crashes can leave protected runtime artifacts. Windows Job Object cleanup proves process termination, not guaranteed artifact deletion or power-loss durability. Existing Cloudflare services, DNS, firewall and private applications were untouched.


## Publication command integration contract

Owner bearer management is a separate loopback facade, not browser login or automatic public ingress. Version-1 creation accepts only requestId and bridgeId; the verified manage-scoped principal owns the new bridge, the host generates its immutable connector slot, and initial desired state is unpublished. Existing scoped credentials must explicitly permit that bridge ID; this does not bootstrap a production owner account.

Each new publication request requires a UUID requestId and exact expectedRevision. One immediate SQLite transaction records the command receipt and bridge revision/state together. A requestId is scoped to its owner: exact replay returns the same operation, changed content conflicts. Every new accepted publication command increments revision, including an explicit same-state reassertion. Stale revisions and cross-owner calls do not mutate anything. The schema migrates host metadata v1 to v2 without replacing bridges. The bounded command journal fails at capacity instead of evicting replay protection.

After commit, the service synchronously invalidates the current binding and active gateway grants before acknowledging acceptance. It then withdraws that exact captured generation; completion becomes applied only after native inactivity, otherwise failed with a sanitized code and the port remains quarantined. Applied publication policy never means connector-ready. Request cancellation after commit cannot cancel or repeat the accepted transition. A process-held SQLite sidecar lock permits one lifecycle worker per host store; a restarted worker marks interrupted accepted receipts failed rather than claiming completion or replaying application writes. Desired state survives, live readiness does not.

Acceptance: red-first deterministic regressions for ownership, stale/replayed/concurrent commands, atomic rollback, invalidation-before-ack, cleanup failure and migration/restart; then real HTTP management, durable stores, gateway and frps/frpc with isolated synthetic apps. Existing Cloudflare/DNS/firewall/private applications stay unchanged.

### Observed publication verification

The new suite first failed on missing service imports; that red run did not exercise every behavioral assertion. Publication regressions subsequently passed (8 cases, 36 assertions), covering ownership, concurrent CAS/replay, invalidation-before-ack, quarantined cleanup failure, atomic insertion rollback, interrupted receipts, worker exclusion, HTTP guards and v1 migration. The focused storage/schema/binding/publication run had 31 passes before the added migration case. Two TypeScript-only fixture errors (header-map inference, readonly capability tuple) were corrected; final type checking passed. No second full-suite result is claimed.

The enhanced native verifier exercised real bearer owner HTTP, signed JWT verification, durable stores, encrypted connector records, gateway, frps/frpc 0.72.0 and a synthetic loopback app on Windows/Bun 1.4.2. Owner creation chose the connector slot and unpublished initial policy. Publish applied while connection remained waiting; only the real probe changed the view to ready. Cross-owner and stale requests were denied without revision mutation. Unpublish invalidated the active lease before the HTTP acknowledgement, closed the real SSE stream, denied further writes and became applied after native cleanup. Exact request replay retained its operation ID/revision; the app write count remained one.

After closing the original service/gateway/native/store, an independent Bun worker committed an accepted policy command then exited without completing it. A reopened database and reconstructed gateway/native/service preserved desired publication and creation receipts, marked the interrupted operation failed, returned that same failed receipt on replay and denied app access before reconnect. Generation recovery, connector loss and credential expiry also passed. Temporary processes/state and downloaded proof engines were removed.

Use the publication service for live changes; low-level repository saves are not an active-stream revocation API. Accepted operations continue independently of the submitting HTTP response. Failed/interrupted receipts do not roll back committed desired state, and applied receipts never establish public availability. The single-worker lock coordinates this host composition, not separate distributed gateway processes. Journal capacity is bounded without eviction of idempotency records. Public HTTPS/account setup, browser/CSRF UI, second-PC/hosted clients, packaging and previously recorded POSIX/crash-artifact limits remain unverified.

## Runnable development CLI contract

Compose the existing components in a real development entry point, not a packaged release claim. This Windows-native CLI requires Bun and supplied pinned frp 0.72.0 assets; other launcher platforms fail closed until their forced-parent/artifact lifecycle is implemented and proved. Configuration is strict, owner-private and contains only public policy/paths/references. Native bytes/notices are read from protected absolute paths, verified against explicit hashes and copied to the existing private cache. No automatic downloads, firewall/DNS/service changes or fixture issuer fallback.

Commands are `host|connector --config <path> [--init] [--secrets-stdin]`. Host init explicitly creates a new private state/vault, verifies an externally issued owner at+jwt against pinned trust, records a self-principal owner grant limited to configured bridge IDs, and protects the issuer registration token. An initialization marker is written last; missing/incomplete state never silently resets. Normal host launch only opens initialized state. Connector init requires an enrollment token and exact local-endpoint confirmation before redemption; normal launch cannot change the persisted approved host/destination. Vault passphrases, confirmation, owner/registration/enrollment tokens arrive through hidden terminal input or an explicitly selected bounded stdin JSON packet, never argv/environment/config/logs.

Host launch composes stores, vault, authority, maintained issuer, enrollment, owner management, native bindings and gateway behind one loopback HTTP entry. Only explicit management/enrollment/binding/MCP paths route to fixed private components; engine hooks/admin remain unreachable. Preserve external Host/Origin and rebuild only the binding-control Host. No listener is called public-ready. Connector launch freshens the token even after initial enrollment, then connects; local setup can consume an issued token's lifetime. Later renewal stops/rebinds generations. Ready still requires the authenticated host probe. Unknown writes are never replayed.

Structured stdout contains bounded status events, IDs, generations and nonsecret configured addresses only. Local `q` and native console Ctrl+C trigger the shared abort/cleanup path; generic OS signal handlers do not constitute a universal Windows graceful-signal guarantee. A bootstrap creates a breakaway lifetime-pipe guardian, which atomically assigns native children to a separate kill-on-close Job Object. On parent-only death, that guardian kills/waits and deletes only validated generated artifacts. The containing job must allow breakaway; forbidden breakaway fails closed. Stale artifacts block startup. Guardian/OS destruction and power-loss cleanup remain separate limits.

Acceptance uses independently spawned actual CLI host/init/connector processes, a maintained isolated Node issuer, temporary private state and a synthetic real HTTP MCP server/client. Verify enrollment, initialize/list/read/write, statuses, renewal, restart, wrong passphrase/hash/config/duplicate launch, denied routes, orderly shutdown and forced-parent artifact cleanup. No real private app or production identity account is used.

### Observed development CLI proof

Implemented `src/main.ts`, private launcher schemas, explicit host/connector initialization, secure input, fixed public-to-private route composition, fresh-token startup, renewal/status and ordered cleanup. The launcher has no automatic issuer, native downloader, production credentials, cloudflared controller or deployed public endpoint. Native cache inputs and notices must be supplied/pinned by the operator.

Red-first CLI tests initially failed on absent launcher modules. Consumer regressions also exposed three integration failures: buffered POST bodies could drain before proxy piping after async authorization; the default Windows helper lifetime did not survive parent death to delete artifacts; and the Windows facade closed all connections before requesting listener close. A deterministic buffered-upload regression first timed out, then passed after explicitly pausing before the counting listener/pipe. No extra buffering, write retry or security bypass was added. Native ownership now uses the explicit breakaway guardian, and listener shutdown uses the existing close-then-close-all convention.

An initial short-lived enrollment token also aged during real vault/asset setup, causing renewal immediately at first MCP use. Every first native connection now freshens that token through the maintained issuer grant. Windows raw-mode terminal input failed with errno 1 in ConPTY; native intercepted console input replaced that path. Native helper readiness includes enabling its own Ctrl+C handling before showing prompts; the launcher does not rely on Bun raw mode.

Observed validation: 20 focused CLI/native/HTTP-proxy tests passed with 69 assertions; final console-specific changes then passed 5 CLI cases with 27 assertions and final type checking. `bun run start --help` ran the actual entry point. Independent host init/run and connector init/run CLI processes exercised the maintained temporary Node issuer, private vault/stores, supplied frp 0.72.0 binaries and actual MCP server/client SDK 2.4.0. The proof passed explicit initialization with no listener, wrong passphrase/hash denial, duplicate-host denial, private-route rejection, modern connect/discovery/write, legacy initialize/read, anonymous denial, renewal to a newer generation, orderly connector stop, parent-only forced connector/host death with artifact removal, persisted desired publication but no stale ready after restart, reconnect/read without extra committed writes, unpublish and final listener cleanup. Sample fixture secrets were absent from captured CLI diagnostics.

Separate real Windows ConPTY probes verified no-echo secret entry, exact Unicode/backspace handling through a hash comparison, local `q` and Ctrl+C abort after native input readiness. Ordinary redirected automation used the explicit bounded stdin packet; no secrets were supplied through argv/environment/config. Temporary accounts, app database, native processes/state and downloaded proof engines were removed.

Reproduce with `bun scripts/verify-cli.ts --frp-dir /absolute/path/to/verified/frp_0.72.0_release`. These tests use loopback HTTP/WebSocket and a disposable issuer, not production identity accounts, public HTTPS/WSS, a second PC, Claude web or Codex Cloud. Physical packaging/install UX, POSIX launcher/forced-parent cleanup and whole-guardian/OS destruction remain outside the observed proof. Existing Cloudflare services, DNS, firewall and private applications were unchanged.

## Better Auth compatibility gate

The user selected Better Auth after the lightweight-provider comparison. A real embeddable Better Auth 1.7.29 + OAuth Provider component uses Bun's SQLite driver, not a custom OAuth server or fake RFC7592 endpoint. This component checkpoint proved an injectable identity/connector adapter, real native/MCP composition and compiled Windows identity smoke operation. The subsequent host integration below supersedes the checkpoint's external-issuer CLI composition limit.

`openBetterAuthIdentity` owns a private identity SQLite database, Better Auth signing/session state and owner service-account configuration. It receives an explicit issuer, distinct owner/connector resources, strong server secret, owner credentials and an unlocked platform vault. It exposes a closed public discovery/JWKS/token/introspection/revocation surface, an owner-only token helper for trusted composition and an actual `ConnectorIssuer` adapter. No anonymous signup/DCR or browser admin CRUD routes are published. Bootstrap and administrative client creation are server-side Better Auth APIs authenticated as the configured owner; machine scopes/resources are explicitly server-assigned. This does not implement human login UI.

Keep protocol client renewal as standard client credentials. The adapter must use Better Auth's actual authenticated client deletion API, retain the authenticated cleanup capability in the encrypted vault and preserve the existing durable enrollment receipt/unknown-outcome behavior. Initial and reopened state must be distinguished; unrelated databases, changed owner credentials, untrusted management destinations and missing cleanup credentials fail closed. Persist keys/clients across restart; delete client and invalidate platform policy separately because a signed JWT does not vanish when its client is deleted.

Acceptance starts with failing real-token tests, then verifies separate owner/connector audiences and scopes, denied public registration, denied scope/resource escalation, persisted restart and deletion, current enrollment/replay/revocation invariants and actual frps/frpc + HTTP MCP read/write. Prove the same component under Bun Windows standalone compilation rather than inferring packaging from docs. Use only temporary private state/ports/accounts; no production identity account, DNS/Tunnel, firewall or private app changes.

### Observed Better Auth compatibility proof

The initial real-token tests failed before the component existed. Additional red-first cases caught two consumer-visible lifecycle bugs: ending a cleanup session immediately made deletion recovery fail after the issuer mutation but before the durable cleanup acknowledgement, and reading slow request bodies before reserving admission let requests bypass the concurrency bound. Cleanup capabilities now remain authenticated for their Better Auth session lifetime (configured expiry 48 hours), and body reading occurs inside the reserved slot with a five-second deadline and 64 KiB limit. Invalid provisioning inputs also keep accidental secret values out of thrown errors.

The real Windows/Bun 1.4.2 source-mode verifier passed separate owner/connector RSA `at+jwt` issuance, persisted identity reopen, one-use HTTP enrollment/replay denial, actual frps/frpc 0.72.0 + MCP SDK 2.4.0 discovery/write/read, renewal/new binding generation without replaying the committed write, another identity database reopen followed by renewal/MCP read, platform revocation/native binding invalidation, actual issuer client deletion and denied further renewal. All identity, platform, connector, app database and native state used private temporary directories and isolated loopback ports. This was an identity-component reopen, not an observed production host process or second-PC restart.

An actual Windows standalone executable also minted/verified owner and connector JWTs and reopened its private identity database. Straight multi-entry compilation first failed to locate the KDF worker's virtual path, and eagerly importing the optional MCP SDK triggered a Zod initialization error. The reproducible build now independently bundles the authoritative KDF worker as CommonJS and injects that trusted code at build time; the same RPC/data validation still runs in an isolated worker. No source from requests, configuration or the network can select that code. The worker bootstrap no longer uses top-level await, and the verifier loads optional MCP SDK modules only in its native branch. The executable used no external Bun/Node/Java process or database server. This is not a shipped full-product executable; strict runtime prohibition of worker code strings was not exercised.

The former provider-specific realm generator, external Java fixture and relaxed token-type profile were removed rather than kept as compatibility shims. Independent standards interoperability tests remain useful. At this checkpoint the host CLI still used an external adapter; the subsequent host integration below replaces that runtime path. Human-facing login/consent UI, production TLS, second-PC and hosted-client compatibility remain separate gates.

Final affected identity, credential, enrollment, CLI and vault suites passed 40 cases/222 assertions with one skip; `tsc --noEmit` passed. Source native/MCP verification completed successfully in 50.87 seconds; the build plus identity-only standalone run completed successfully in 12.48 seconds. These timings identify observed runs, not performance guarantees.

## Host embedded-identity integration contract

Clean launcher cutover: host configuration supplies `identity.ownerEmail` and connector token lifetime, not an external issuer/trust/registration token. Derive issuer `/auth` and distinct owner/connector resource identifiers from the explicit public origin; development resource identifiers remain HTTPS names even when loopback transport uses HTTP. Host init accepts vault passphrase/confirmation plus an owner password (12..128 characters), creates the private Better Auth identity state, and encrypts the stable server secret and owner bootstrap credential in the vault. Better Auth remains responsible for password hashing. Reopen requires only the vault passphrase. Persist the reviewed email/origin/bridge scope so changes cannot silently widen existing grants. Existing external-issuer state/configuration is not automatically migrated or adopted.

Init does not listen or need public DNS/TLS. Credential verification may use an explicitly injected in-process pinned JWKS transport while retaining the same signature/type/issuer/audience/body-size checks. Normal startup opens identity state first and starts a loopback authentication component plus the fixed public HTTP facade before native frps discovery. During startup only allowed authentication/discovery paths are routable; management/MCP/binding routes return unavailable without contacting upstreams. Activate the complete owned route set atomically only after native/control/gateway components exist. Stop accepting public requests before withdrawing/closing components. The separately configured frp connector WSS ingress is unchanged by this HTTP composition task.

Expose maintained Better Auth owner email sign-in/sign-out, not signup or client administration. A successful owner session may POST an empty JSON object to `/owner/access-token` with exact public Origin and the authenticated cookie. Validate the configured owner session, mint an actual owner OAuth access token through Better Auth, verify its fixed bootstrap client/issuer/audience, and durably register only the configured bridge scope before returning it with no-store headers. No caller-supplied actor, bridge IDs, client ID or destination participates. This is an authenticated application credential-issuance action, not a replacement OAuth protocol or an anonymous bearer-token registration endpoint. Signed OAuth scopes alone never grant bridge policy. Session logout stops new issuance; individual bearer-token expiry/revocation and connector revocation remain distinct.

Keep server/owner/client secrets out of configuration, argv, environment and routine status output. The encrypted owner bootstrap password is used by the existing server-side Better Auth administration contract; it is not a connector/agent credential. Public requests never choose private proxy destinations, forwarded identity headers are stripped, and the identity adapter rebuilds only its configured canonical public URL after checking Host. Preserve Origin/CSRF/cookie protections; no global disabling to accommodate the proxy.

Acceptance: observe red tests for new init/config shape, auth-only startup gating, unauthorized/CSRF/changed-scope denial and real owner-session-to-policy issuance. Then run actual independent host/connector CLI processes with no Node/Java/other issuer fixture: init without serving, wrong password/asset/duplicate denial, owner sign-in and discovery through the one origin, MCP modern/legacy read/write, renewal, real host process restart with persisted identity, fresh owner login/token, connector revocation/unpublish and owned shutdown/crash cleanup. Use temporary private stores/apps/ports only; public TLS/Cloudflare/second-PC/hosted-client/browser UI remain unverified.

### Observed host integration proof

Red-first host/config tests failed before the cutover. Final affected suites (`host-identity`, `cli`, `credential-authority`, `better-auth-identity`) passed 20 cases/129 assertions with no failures; `tsc --noEmit` passed.

The actual independent host/connector CLI verifier completed successfully in 222.99 seconds using verified frp 0.72.0 and temporary private state. It exercised explicit init/wrong-passphrase/corrupt-asset denial, duplicate-host rejection, real owner sign-in/discovery/durable policy, modern MCP initialization/discovery and legacy read compatibility, real MCP read/write and connector renewal, orderly shutdown, parent-only connector/host death with native secret-artifact cleanup, and a real host process restart preserving owner account, issuer keys and scoped access. Unpublish/restart checks rejected access without replaying the committed write; sampled-secret diagnostics checks passed. The verifier removed its temporary state. Timing describes this run, not a performance guarantee.

No Node/Java/standalone issuer fixture was used by this CLI scenario. Public TLS/Cloudflare routing, a second PC, hosted clients, human-facing browser UI and a compiled shipping host/connector executable were not exercised. The earlier compiled executable proof remains identity-only.

## Actual public host acceptance contract

Next bounded gate: reuse the approved existing Cloudflare routes (`axbridge.axsdk.ai` to loopback 18080, `connect-axbridge.axsdk.ai` to loopback 17000) without changing DNS, Tunnel configuration, credentials, firewall or the cloudflared service. Run the actual host and connector CLI, not the older bearer/token proxy fixture. Extend the CLI verifier with explicit `--allow-public-test` opt-in; default remains isolated loopback. Public mode uses HTTPS origins, `development:false`, normal certificate verification and only generated owner/connector credentials, an isolated app/database and a temporary bridge policy. Refuse occupied ingress ports rather than stopping/adopting another service.

Verify discovery and owner sign-in through public HTTPS, Secure/HttpOnly session cookies, Origin/session denial, durable scoped bearer authorization, private-route denial, real connector enrollment/OIDC/WSS, MCP initialization/discovery/read/write and incremental SSE progress. Exercise renewal, restart, unpublish and existing parent-death cleanup without replayed writes. Revoke/delete temporary exposure by stopping owned listeners/processes and removing temporary state in finally. This is a reproducible temporary public acceptance run, not an unattended deployed account/service or a hosted-client compatibility claim.

A second-PC acceptance run must execute the real connector on an explicitly identified separate machine, with approved loopback MCP state there. Merely having unrelated SSH hosts configured is not authorization to use them; a same-PC public HTTPS/WSS result is not cross-PC/NAT proof. Do not silently substitute a raw frpc fixture for the product connector or claim non-Windows launcher support.

### Observed actual public host proof

Before startup the actual discovery URL returned HTTP 502. The new opt-in CLI acceptance scenario then exercised the real embedded-identity host and connector, rather than the older proxy/token fixture. Initial verifier probes incorrectly supplied invalid management bodies and expected authentication status for a nonexistent MCP registration; corrected them to valid management requests and a ready MCP route. Those probe failures were not evidence of upstream unauthorized access.

The complete public scenario passed in 251.43 seconds using Bun 1.4.2, Windows x64, frp 0.72.0 and the existing Cloudflare routes. It verified HTTPS owner login/discovery, Secure/HttpOnly/SameSite=Lax host-only session cookies, Origin/session rejection, missing/invalid credentials on protected management/enrollment/binding routes, and missing/invalid MCP credentials rejected without reaching the temporary application. Actual public WSS enrollment, modern and legacy MCP, one durable write, incremental SSE, renewal, real host restart, parent-only crash artifact cleanup and unpublish termination of active upstream work passed. Subsequent requests to an unpublished bridge were denied; no write was replayed. This run used both processes on the same physical PC and removed temporary state.

This is HTTP-client evidence, not human-facing browser UI or Claude web/Codex Cloud compatibility. Transparent public client-abort propagation remains unsupported; the active-stream proof above concerns explicit publication shutdown. Cloudflared continues running unchanged, but the temporary axbridge listeners were stopped; this is not a persistent deployed account/service.

### Second-PC acceptance design

`scripts/verify-cross-pc.ts` requires explicit public opt-in and an approved SSH `user@host`. It keeps strict host-key checking enabled and never edits SSH trust itself. Copy only product source, the frozen package/lock files, a synthetic MCP fixture, verified frp and a digest-checked copy of the host Bun into a new owner-private directory on the second Windows PC. Install dependencies there with scripts disabled and a temporary cache; do not upgrade existing Bun or relax the lockfile. Transfer no credentials in argv/config/scp: owner/connector passphrases and one-use enrollment travel only through owned local/SSH stdin pipes.

The second PC runs a loopback-only MCP server with its own temporary SQLite database and the actual product connector. Returned machine identity must differ from the host's and match the approved SSH machine. Through the real public host, prove one durable write, discovery/read, incremental SSE, missing/invalid credential denial without remote app contact, renewal, connector stop/unavailability, restart without replay and unpublish/new-access denial. Close owned CLI/fixture processes and refuse to erase remote native state if credential-artifact cleanup is still pending. This gate neither exercises an arbitrary other SSH host nor changes accounts, firewall or services.

### Elevated Windows private-file correction

The approved second PC exposed a real ownership boundary: its elevated token creates files owned by `BUILTIN\Administrators` even beneath a directory explicitly owned by the user SID. The existing strict validator correctly rejects that owner. Do not accept the administrators group as a substitute owner or bypass ACL checks. Add a real-filesystem regression on that machine before the fix, then make exclusive `writePrivate` creation assign the current user as owner with a user-only protected file ACL. Keep directory/file inheritance rules distinct. If securing a newly created file fails, remove that file and fail closed; never alter/delete an already existing destination. Supplied scp assets/config are verifier-owned new non-secret files and require explicit owner assignment as part of isolated setup.

The new `vault-files` regression failed on the elevated second PC before the fix (0 passed, 1 failed), then passed in isolated setup before the remote MCP fixture reached ready. Local affected `vault-files`, `vault` and `cli` suites passed 17 tests/97 assertions with one skipped case; type checking passed. The validator still rejects foreign owners/permissions. The remote source runner also preserves strict lockfile behavior by copying/digest-checking Bun 1.4.2 into temporary state instead of upgrading the machine's existing incompatible Bun.

### Cross-PC clock-domain correction

The real second-PC run reached authenticated MCP read/write, ten incremental progress events and unauthorized-access denial, then failed before renewal. A separate bounded SSH time observation placed that PC 35.3–39.8 seconds behind the host. The connector scheduled renewal and relay expiry using the host's absolute `expiresAt` against its own wall clock, so the host expired the lease first. Keep the failing real cross-PC renewal scenario as the regression; do not change either machine's time or relax issuer/JWT expiry validation.

The authenticated host binding reservation must return a bounded positive `leaseDurationMs` computed from its verified credential expiry. The connector subtracts the full reservation round-trip conservatively by anchoring that duration at request-start `performance.now()`. Carry the resulting process-local monotonic deadline on `ConnectorSession`; use it for renewal scheduling, local session expiry and relay lifetime. Translate only the relay's local admission deadline into its local wall-clock domain; never rewrite persisted/signed issuer timestamps. Host and frps remain authoritative for authentication, expiry, revocation and binding policy. Remove client-side absolute-wall-clock expiry comparisons; enrollment still checks receipt/bundle consistency and every launch renews before host reservation. Reopening never restores a persisted monotonic deadline. This ticket-field cutover is required on both host and connector; there is no legacy fallback.

### Observed second-PC acceptance

After the ownership and clock-domain corrections, the complete `verify-cross-pc.ts` scenario passed in 245.18 seconds. The host was `DESKTOP-P67D9P2`; the actual connector and synthetic loopback MCP/SQLite app ran on the approved separate Windows machine `DESKTOP-TGHLD9H`. Both used the isolated Bun 1.4.2/frp 0.72.0 profile. Actual public MCP discovery/read/write, ten incremental SSE progress events and anonymous/invalid-credential denial without remote app contact passed. Renewal produced a later ready generation; connector stop made access unavailable, restart restored the same single committed write without replay, and unpublish terminated the connector and denied new access. Owned CLI/fixture processes stopped and temporary state on both PCs was removed. Sampled-secret diagnostics assertions passed.

The ownership regression was observed failing on the elevated target before its fix. The first complete cross-PC attempt then exposed the real clock-domain renewal failure; the corrected run passed without changing either system clock. The later enrollment/native-lifecycle/binding regression group passed 18 cases/74 assertions and type checking; the earlier private-file/vault/CLI group passed 17 cases/97 assertions with one skip. These are focused checks, not a claim of a new full-suite run.

The approved SSH host-key replacement was performed only after the user confirmed the exact new fingerprint independently. The runner itself retains strict checking and changes no SSH trust, accounts, installed Bun, DNS, Tunnel, firewall or services. A temporary digest-checked Bun copy handles the target's incompatible installed lockfile parser. All application data in these runs was synthetic.

Limits: the SSH target used a private network address; independent-network/NAT topologies were not exercised. The observed negative clock offset was approximately 35–40 seconds, not an exhaustive positive-skew/drifting-clock test. Transparent public client abort remains unsupported; explicit cancellation/deadlines and publication shutdown retain their documented distinctions. Human-facing browser UI, Claude web/Codex Cloud OAuth compatibility, non-Windows launchers, general HTTP-to-MCP/axcanvas adaptation, multi-user isolation and a compiled shipping product remain separate gates. Existing cloudflared stayed unchanged, but temporary axbridge host/connector listeners were stopped; this is acceptance proof, not a persistent production deployment.

## Owner-only hosted OAuth implementation contract

Official Claude documentation supports hosted OAuth authorization code/S256 PKCE, protected-resource metadata, refresh and manually supplied client IDs. OpenAI documentation and the authenticated ChatGPT UI expose custom MCP through Plugins. The separately inspected `/codex/` page displayed Codex marketing content and links to Plugins, not an exercised Codex Cloud MCP task surface; ChatGPT success must not be reported as Codex Cloud execution. The user logged into dedicated headed validation windows. Historical partial results and failed execution are recorded below; subsequent actual-client success is recorded under hosted reacceptance.

First integration uses two server-reviewed public clients with exact official Claude/OpenAI HTTPS callbacks, `authorization_code`/`refresh_token`, required PKCE, explicit consent and only `bridge:access offline_access`. Client IDs are public; no client secret is needed or exposed. Native owner/connector machine clients remain distinct and client-credentials-only. Do not enable open DCR, arbitrary callbacks, CIMD fetching or client CRUD endpoints merely to simplify discovery. Actual hosted UI must offer the documented manual-client configuration; verify this instead of claiming support from local probes.

Each configured owner bridge gets its exact MCP URL as an OAuth resource. Serve RFC9728 resource metadata and RFC8414 path-based issuer discovery, and add the resource-metadata challenge to MCP 401s. Support multiple pinned audiences per issuer/use without trusting token-selected destinations. Better Auth owns authorization codes, signed continuation queries, PKCE, owner password/session verification, consent, token generation and refresh rotation. Product UI consists only of real login, signed-query-verified consent and owner client/access controls; preserve CSP/Origin/cookie protections. No account creation, full management dashboard or general multi-user authorization is in scope.

Promote an OAuth JWT to bridge access only after issuer verification, pinned owner human subject/client/resource checks and an atomic durable credential/client association. Map it to the existing server-owned bridge owner, never a supplied actor/user ID. Access tokens cannot grant management or connector permission. Token issuance fails closed if platform registration fails. Add an atomic version-3 hosted-client/token ledger to the existing credential metadata database; store no access/refresh tokens there. Owner revocation makes client registration sticky-revoked and invalidates active credential leases before acknowledgement, then disables the actual framework client. Any racing refresh/token response for that client remains denied. An explicitly reset client must get a fresh ID; old revoked credentials never revive.

Acceptance: real maintained OAuth code/PKCE/consent/refresh; wrong redirect/verifier/scope/audience, missing/foreign owner session, tampered signed query, cookie-as-agent credential, expiry and revocation rejected without app writes. Verify actual login/consent UI in a browser, then connect the real hosted clients to an isolated MCP/SQLite fixture over existing public HTTPS/WSS and exercise discover/read/write. Temporary cloud connectors and owned local runtime state must be removed afterward. Record each actual hosted surface separately and do not claim unsupported/unreachable capabilities.


### Observed hosted OAuth implementation and limits

Implemented reviewed public clients, exact MCP protected-resource metadata/challenges, same-issuer pinned audiences, code/S256 PKCE/consent/refresh, real owner UI and an atomic v3 credential/client ledger. Revocation invalidates live leases before acknowledgment and prevents subsequent refresh/token registration; agent grants contain bridge access only. Machine connector and owner credentials remain separate.

Focused security checks passed 22 cases/147 assertions plus type checking. A later real-browser flow returned `invalid_consent` for the provider's single `oauth_query` wrapper. A red-first HTTP case reproduced 403 instead of 200. Shared normalization now supports direct signed queries or one opaque wrapper, rejects mixed/nested wrappers, and preserves provider signature/resource/callback verification. The subsequent OAuth/host/CLI group passed 8 cases/88 assertions and type checking.

The next two paragraphs describe the earlier failed checkpoint, not the subsequent reacceptance result.

The actual public browser UI completed owner sign-in and displayed consent/client controls. Claude web completed OAuth and displayed `axbridge_probe_read` and `axbridge_probe_commit`. ChatGPT Plugins completed OAuth and created its plugin; no successful tool call was observed. Manual public client IDs and no client secrets were used; OpenAI's optional OIDC email/domain feature was disabled, not OAuth authentication.

Hosted execution did not pass. Claude reported disconnected MCP and 503; ChatGPT reported execution failure. The disposable database contained no commits. Independent authorized HTTP inspection found the bridge `published` but `waiting` and returned 503, distinguishing unavailable native transport from a claimed tool success. The first connector trace reached generations 1–9 before stopping; a second interactive runtime also stopped its connector. The cause of that native lifecycle loss is unresolved; the fixture now reports bounded role events rather than hiding their timing. Increasing the second fixture's connector TTL to 600 seconds did not establish continuous operation. Do not present fixture startup, OAuth success or discovered tools as successful hosted calls.

At that checkpoint the wrapped-continuation fix had real-provider HTTP regression proof only. The later successful hosted run is recorded below. Codex Cloud tool execution, continuous operation, general multi-user authorization and shipped packaging remain unverified. Owned temporary local runtime state and temporary cloud registrations were removed. Existing Cloudflare/DNS/services and real application data were not changed.


## Connector recovery contract

Scope: repair the proven single-health-failure terminal path, not the historical unknown first fault or hosted-client acceptance. The host retains immediate binding invalidation on a failed native probe; no liveness grace period weakens credential/policy revocation. A disconnected connector closes its old native process and relay before recovery, then obtains a fresh machine grant through the existing registered-client/rotation authority and requests a new generation. Only transport connections and reviewed credential rotation are retried; application HTTP requests and writes are never queued or replayed.

`ConnectorSession.closed` carries a safe typed failure code and phase after cleanup. Network/timeout, HTTP 429/5xx, lost binding, native exit and native startup failure are recoverable. HTTP 401/403, invalid control responses, rejected protocol/configuration, credential expiry and unconfirmed local cleanup are terminal. Published/owner/connector checks precede allocation; unpublished policy returns 403, while a missing binding or quarantined allocation returns 503 only after authorization checks. A fresh grant cannot bypass revoked enrollment or publication policy.

The composition owns bounded attempts (five, with abortable 2/4/8/16-second retry delays and a 2-second pause before outage recovery), cancellation and scheduled renewal. The initial 1/2/4/8-second policy exhausted its budget just before a real 20-second host restart finished; the revised bounded policy allows that observed startup window. Each retry revalidates host identity and registration; ambiguous local credential persistence is terminal. Credential rotation retries explicitly mint a fresh machine grant and use the existing durable registration path, not replay a business mutation. Structured events contain only allowlisted code, phase, HTTP status, attempt and generation; no exception text, upstream payload, token, secret or arbitrary destination enters diagnostics.

Acceptance: deterministic policy regressions for transport recovery, terminal authorization and cleanup, retry exhaustion and cancellation. Then isolated real Windows/Bun/frps/frpc proof of one failed status request, actual native loss, new-generation recovery, exactly-once app writes, and terminal revocation/unpublish. Existing Cloudflare configuration and private apps stay untouched. Cleanup must handle an already exited child without hiding its failure behind EPIPE. Other product gates remain separate.


### Observed bounded-recovery proof

The prescribed planning/design → TDD → live verification sequence was followed. Ten focused regressions passed (35 assertions); within that group, red-first cases caught missing cleanup-failure diagnostics and cancellation not reaching a real in-flight issuer HTTP request. The final retry-budget case passed with the revised five-attempt 2/4/8/16-second policy, and type checking passed. A focused related group had 41 passes and one invalid legacy migration fixture; the fixture was corrected to remove v3 tables before declaring v1, and that migration case passed without changing production migration behavior.

The real Windows/Bun 1.4.2/frp 0.72.0 CLI completed 18 checks through the existing public HTTPS/WSS routes in 326.06 seconds. One deliberately injected real HTTP 503 was delivered only after secure staging/atomic marker publication. The exact temporary-cache frpc executable was separately terminated. Each recovered into a newly confirmed generation, and a real host restart recovered after the bounded timing adjustment. No old native/relay context was reused.

Actual MCP discovery/read/write/incremental SSE, normal renewal and legacy read passed. Mutation handler calls and durable rows both remained exactly one across all recovery scenarios. Unpublish terminated active work and rejected new requests; revoked enrollment ended the CLI rather than restoring access. Forced connector-parent death cleaned native credential artifacts. Synthetic secrets were absent from collected diagnostics; temporary state/assets were removed and ingress ports 18080/17000 were confirmed closed. No Cloudflare/DNS/private-app changes were made.

These checks certify the finite exercised same-PC public recovery scenario, not the historical first spontaneous trigger, independent-network/second-PC recovery, actual hosted-client execution, unbounded outages, continuous operation or shipping packaging. Exhausting the retry budget remains a terminal, fail-closed outcome.

## Observed actual hosted read/write reacceptance

Following the bounded connector-recovery fix, the planned isolated acceptance used the actual headed Claude web and ChatGPT Plugins interfaces, not a local MCP client in their place. Existing approved `axbridge.axsdk.ai` HTTPS and connector WSS routes were unchanged. The fixture ran the real Windows/Bun 1.4.2 host/connector with digest-verified frp 0.72.0 and a disposable loopback MCP/SQLite application. No production app data was published.

Fresh reviewed public client IDs, manual registration, no client secrets, owner sign-in, actual signed consent and `bridge:access offline_access` were used. ChatGPT's optional OIDC email/domain feature remained disabled; OAuth authentication remained enabled. A stale connector from the earlier owned acceptance attempt was removed through Claude's UI before creating the fresh connector.

ChatGPT Plugins executed `axbridge_probe_read` → `axbridge_probe_commit` → `axbridge_probe_read`, committing `6bfe0168-f6a3-43e4-a46a-a3425924c38a`. Claude web then executed the same sequence, with each requested call approved once through its real permission controls, committing `6364055f-4091-4793-949f-56c3ebf94a26`. Both actual conversations returned the fixture's exact nonce `314091e2-ad22-4188-a137-0b2148e1b0e5`; each final read included its authorized UUID. The upstream fixture recorded exactly those six calls in order, and its independent SQLite receipt contained exactly the two expected rows. Its role receipt still showed a ready connector in generation 1. Model-written success summaries alone were not treated as proof.

No new runtime defect was exposed and no runtime implementation or additional regression test was needed for this reacceptance. The existing real-provider hosted OAuth regression passed once: 1 case, 41 assertions, no failures. Earlier red-first OAuth/security and recovery evidence remains recorded separately.

Cleanup used the real owner revoke controls; both profiles displayed “Access revoked.” Claude's temporary connector and the ChatGPT plugin were deleted through their respective actual interfaces, and their absence was verified. The runtime exited 0 with clean host/connector shutdown and removed its disposable state; temporary downloaded assets were removed. Ports 18080 and 17000 were confirmed closed. Collected role diagnostics contained none of the synthetic input credentials. Existing DNS, Cloudflare configuration, unrelated registrations/services and private application data were not modified.

This accepts the finite owner-only actual Claude web and ChatGPT Plugins OAuth/read/write path through the local-PC-hosted gateway. It does not establish Codex Cloud MCP execution, a hosted-client outage/recovery scenario, second-PC hosted execution, continuous availability, multi-user isolation, shipping packaging, general HTTP-to-MCP conversion or an axcanvas adapter. The separately inspected Codex URL presented marketing/download content; no supported Codex Cloud task was exercised.

## Actual hosted lifecycle acceptance design

Next isolated slice: extend the opt-in hosted fixture, not product transport, with explicit stdin-only one-shot status-503/native-loss controls, an unpublish command, bounded read-only work/progress and independent mutation-invocation counters. Faults target only the fixture's own connector and exact private-cache frpc path. Existing Cloudflare routes and private applications remain unchanged.

Acceptance uses the actual Claude web and ChatGPT Plugins clients. Establish distinct synthetic writes, interrupt read-only work during transport faults, require new confirmed generations and successful fresh client requests, and compare handler invocation counts as well as durable rows. Interrupted requests need an explicit failure or evidenced client retry, never an assumed automatic resume. Exercise scheduled connector renewal and requests beyond the configured hosted access-token lifetime; do not claim observed OAuth refresh messages without protocol evidence. Test Claude grant revocation while another client remains authorized, then unpublish during the other client's active work and reject fresh access. Record actual progress delivery separately from server-side notifications, and distinguish active-work termination from mere dashboard state. Clean owned grants, cloud registrations, processes and temporary state afterward. Any exposed product defect requires a failing regression before a fix; fixture-only controls require actual isolated runtime proof, not source-text tests.

## Observed actual hosted lifecycle proof

The designed slice extended only `scripts/verify-hosted-clients.ts`; product transport/authentication logic was not changed. The opt-in runtime adds bounded read-only work, independent mutation invocation/row counters, safe role outcomes, one-shot HTTP 503/native-loss controls, scheduled-renewal observation and owner-authorized unpublish. The native termination control initially failed because its short Windows temporary path did not match the process's canonical executable path. Resolving the exact fixture-owned executable with `realpath` corrected the control; the unique matching live process and subsequent real termination were observed. No process-name-wide kill or authorization relaxation was used.

The completed corrected run used Windows, Bun 1.4.2, digest-verified frp 0.72.0, the unchanged approved public HTTPS/WSS routes, fresh reviewed Claude/ChatGPT public clients, and disposable loopback MCP/SQLite state. Connector credentials lasted 120 seconds; hosted tokens were configured for 90 seconds. Both real hosted clients committed a distinct authorized UUID once. Final nonce: `eb333d93-bda3-48e4-8406-afc4a5e505b3`; final rows: `51908934-6c2f-42ad-b308-b4f06cd6ab15` and `8e6a63d5-9c6a-482a-8ebd-7d74ef5023a2`.

- During actual Claude 20-second work the server emitted one synthetic progress notification before a real connector status HTTP 503. The upstream handler aborted; confirmed generation 2 advanced to 3. Client-side receipt/rendering of that notification was not separately verified.
- Actual ChatGPT 20-second work was interrupted by terminating only the exact fixture-owned frpc executable. Its upstream handler aborted; generation 3 advanced to 4. ChatGPT reported a tool failure and a fresh subsequent read plus a new four-second work call succeeded.
- Scheduled renewal advanced generation 4 to 5, and later to 6. Fresh requests from both clients succeeded after renewal and beyond the configured hosted access-token lifetime without a new consent flow. The role trace proves connector renewal; raw hosted OAuth refresh grant messages were not captured.
- Claude did not promptly complete the interrupted tool turn: its real surface still displayed running at 2 minutes 47 seconds despite server cancellation and successful transport recovery. Its actual “Send now” control was used to replace the turn with the queued fresh request. That newly approved read succeeded with the unchanged nonce and counters. This proves manual post-recovery usability, not transparent automatic completion/resume or prompt Claude error reporting.
- Revoking Claude through the owner UI made its one newly approved read fail with a sign-in-required error and reconnect card. No application handler ran for that denied request. A subsequent actual ChatGPT read still succeeded, demonstrating client-specific revocation rather than a global outage.
- Unpublish during actual ChatGPT 20-second work aborted the handler and terminated the connector with `authorization_denied`, status-phase HTTP 403, followed by its expected failed CLI outcome. ChatGPT reported HTTP 410 for the interrupted work and for a fresh read after unpublish. The fresh denied read never reached the application, and the connector did not restore access.

The independent final receipt contained exactly two mutation invocations and exactly the two expected durable rows: idempotent storage did not conceal duplicate execution. Work counters were four started, one completed, three aborted and zero active. One server progress notification was recorded for Claude; numeric/incremental progress rendering in the actual hosted UI was not demonstrated, and the exercised ChatGPT calls did not request a progress token. A work result's active count includes its own returning handler; the later read/receipt confirmed idle zero.

The completed runtime exited 0 with clean owned-role shutdown after the expected terminal connector denial. Both hosted grants were revoked, and the temporary Claude connector and ChatGPT plugin were deleted through actual UI controls; absence was verified. Temporary databases/configs, private diagnostic receipts and downloaded native assets were removed. Ports 18080 and 17000 were confirmed closed. Collected diagnostics contained none of the synthetic input credentials. No DNS/Cloudflare settings, unrelated services/registrations or real application data changed.

The fixture's initial controls were exercised before corrections: one attempt never executed the pending browser approval, and another stopped cleanly after the native target mismatch rather than claiming a successful kill. Early consent/readiness failures did not cause signature, scope or callback checks to be bypassed. The corrected scenario above, not those attempts, supplies the complete lifecycle evidence. Final verification after the fixture correction: type checking passed; the existing hosted OAuth regression passed once with 41 assertions and no failures. No new product defect was established that required a product-code fix.

Remaining limits: delayed Claude interrupted-call UX, actual hosted incremental-progress rendering, raw OAuth refresh protocol traces, second-PC hosted fault recovery, independent-network/long-outage profiles, continuous availability, Codex Cloud execution, full management UI, multi-user authorization and shipping packaging. The finite exercised scenarios are not an always-on or transparent-resume guarantee.


## Interrupted-response investigation

Scope: distinguish incomplete HTTP/SSE response termination from client request settlement before changing product transport. Keep the gateway transport opaque: it must not parse tool payloads or invent a correlated JSON-RPC result merely to dismiss a hosted client's running indicator. No write replay, signature/scope relaxation, DNS change or live application access is permitted.

`scripts/verify-interrupted-response.ts` is a reproducible isolated diagnostic, not a mocked hosted-client acceptance test. It runs the maintained MCP SDK server/handler and a bounded client call on ephemeral loopback ports. After the client receives a genuine progress notification, the direct path closes its response body; the gateway path aborts its credential lease through the existing product revocation implementation. The client-side response reader records EOF separately from the tool promise's settlement. Cleanup releases the held synthetic handler and closes clients, listeners and upstream servers. No database, native process, cloud registration or private credential is involved.

Observed Windows/Bun 1.4.2, MCP client/server 2.4.0:

| Negotiation | Protocol | Route | EOF after interruption | Tool settlement |
|---|---|---|---|---|
| legacy | 2025-11-25 | direct | 0 ms | timeout, 1199 ms |
| legacy | 2025-11-25 | gateway | 1 ms | timeout, 1200 ms |
| auto | 2026-07-28 | direct | 0 ms | timeout, 1198 ms |
| auto | 2026-07-28 | gateway | 0 ms | timeout, 1199 ms |

Every call remained pending at the 150-ms observation, invoked the read-only handler exactly once, emitted no SDK `onerror` callback, and left zero active gateway exchanges. All rejected with `SdkError: Request timed out` under the explicitly configured 1200-ms call timeout. Measurements are observations, not latency guarantees. The diagnostic exited successfully; the existing 12 transport regressions passed with 34 assertions, and type checking passed.

Installed SDK source supports this distinction: `StreamableHTTPClientTransport._handleSseStream` handles EOF separately from receiving a JSON-RPC result/error; protocol `onerror` is not itself response-handler rejection. The [maintained SDK documentation](https://github.com/modelcontextprotocol/typescript-sdk/blob/v2.4.0/docs/clients/calling.md) provides per-call timeout bounds. The [transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) also treats disconnection and cancellation separately. A transport-level EOF therefore does not promise prompt client-visible completion.

Decision: no new gateway product defect was established, so no production behavior or contract tests were changed. Changing clean EOF to an abrupt socket reset, manufacturing an MCP error, forcing a protocol upgrade or replaying a call is not justified by the measured evidence. This local comparison proves that delayed SDK settlement can occur without the gateway; it does not prove which private library or timeout Claude uses, nor exclude every Cloudflare-specific condition in the earlier hosted fault.

The already-observed actual Claude/ChatGPT lifecycle results above remain authoritative: Claude required its real Send now control before a fresh approved read succeeded; ChatGPT reported the interrupted call failure and subsequently completed a fresh call. Those were not rerun in this diagnostic-only slice. Their existing two mutation invocations/two durable rows remain prior-run evidence, not new measurements. Transparent Claude completion remains unverified; its exact internal cause is unresolved. Manual recovery must never present an earlier cached result as fresh or retry a possibly committed write without application-supported reconciliation/idempotency.
