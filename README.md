# axbridge

Publish local applications through an authenticated gateway and an outbound connector. The complete product is not implemented or deployed. The proposed npm name is not a published-package claim.

## Module structure and contracts

See [ARCHITECTURE.md](ARCHITECTURE.md) for module contracts and implementation gates. Durable host metadata, an internal encrypted vault, scoped frp admission and JWT credential policy/revocation are implemented. Production issuer provisioning, browser login, connector enrollment/registration, native supervision and console remain integration work.

### Internal encrypted vault

`src/secrets/vault.ts` provides `createVault`, `openVault`, `get/set/delete`, `changePassphrase`, `backup` and `close`. See [the vault contract](ARCHITECTURE.md#internal-encrypted-vault). Standard age-encrypted `key.age` protects a generated data identity with a passphrase; `secrets.age` protects entries. Platform SQLite stores references/policy only. A dedicated SQLite writer lock prevents two owners.

Wrong unlock material, malformed/mixed/future payloads and unsafe filesystem permissions fail closed. Writes replace encrypted files atomically; uncertain replacement faults the vault instead of guessing or replaying. Password changes rewrap the identity only; encrypted backup creates a separate new private directory. Values, file sizes and operation queues are bounded.

Callers supply unlock material. Hidden-prompt/FD startup and the runnable host/connector CLI are not implemented by this storage API. Secure unattended startup needs external unlock-material injection; do not save a plaintext key beside the vault. Lost-passphrase and valid-old-backup rollback limits remain. The native keyring backend and dependency have been removed without inspecting/migrating existing credentials.

### Durable credential verification and revocation

`openCredentialStore` stores host-assigned IDs, trusted token issuer/subject/jti, issuer-qualified owner mapping, purpose/audience, scoped capabilities/bridges, expiry and sticky revocation. It stores no bearer tokens or signing keys. Identity/policy is immutable; a revoked ID/token tuple cannot be reused. This is a host-library API, not a public registration endpoint.

The binding is per token jti: a newly refreshed token is not automatically authorized. Trusted issuance/enrollment and connector rebinding must explicitly handle replacement; generic OAuth refresh support is not claimed.

`createCredentialAuthority` implements the existing `CredentialVerifier` for agent/connector JWT access tokens. It pins issuer, JWKS URL, purpose audience, asymmetric algorithms and `at+jwt`; verifies the signature/claims; then reads current catalog policy. Token owner/bridge hints cannot grant rights and token scopes only narrow catalog rights. HTTPS is mandatory except explicit literal-loopback fixtures; JWKS redirects, oversized data and unbounded work are rejected. Browser sessions and opaque tokens are not accepted by this verifier.

Local `authority.revoke(id)` commits before aborting its live signals. A configurable bounded sweep observes external catalog changes and expiry; authority close/store failure invalidates live access. The gateway consumes these signals to stop owned requests; native frp uses its existing callback/heartbeat cleanup. Changing a database flag alone does not promise instantaneous raw-stream termination.

## Implemented boundary

`src/transport/bridge-proxy.ts` implements the fixed-upstream streaming endpoint using `node:http` and `httpxy` 0.5.6. `src/app/host.ts` now composes the registry-backed gateway with required identity/binding providers. No production identity provider, console, enrollment service or native process implementation is supplied.

The registration fixes the public origin, endpoint path and literal-loopback upstream URL. The caller must supply a real credential verifier and explicit concurrency, body and total-duration limits. A grant carries an authority-owned `credentialId`, an expiry timestamp and an authority-owned revocation signal. Credential IDs must uniquely identify credentials, not model-provided actor labels.

The component:

- Fails closed on unknown hosts/paths, invalid Origin, failed authorization, expiry, revocation and unpublish.
- Does not forward caller identity/forwarding headers or the gateway bearer token. An upstream credential is a separate explicit registration option. MCP headers, body, status and streaming responses are preserved.
- Uses Node request/response and upstream stream lifecycle events. Normal request-body completion is not treated as cancellation of the response.
- Closes upstream requests/responses on cancellation, deadlines and authority-owned revocation. Unpublish stops active access as well as admission. Ending a stream does not manufacture a tool success/error or undo a committed write.
- Keeps concurrency and request duration bounded. Oversized known bodies are rejected before forwarding; oversized streaming uploads are terminated when detected. The application remains responsible for transactional side effects.

The gateway authorizes the owner principal, credential use/capability/bridge scope and current binding revision/generation before forwarding. Binding invalidation terminates current exchanges. Loopback port availability is not binding ownership. `src/cli.ts` parses role/config arguments only; it is not a shipping executable dispatcher.

`src/storage/host-store.ts` implements filesystem-only, versioned host bridge metadata with atomic revision checks, immutable ownership, current snapshots and real close/reopen behavior. It refuses unrelated/unsupported/corrupt databases rather than resetting them. It stores no tokens and does not orchestrate publication or terminate active bindings when desired state changes.

`src/tunnel/admission.ts` checks credential-pinned host reservations against current owner, connector, revision, generation and port. `src/tunnel/frp-hook.ts` implements a bounded loopback-only frp 0.72.0 callback listener with server-owned session namespaces/epochs and credential checks on Login, Ping and NewWorkConn. It requires an injected real verifier and native OIDC validation; it neither issues credentials nor confirms bindings. Client metadata is not identity.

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

The intended distribution remains one platform-specific Bun executable supervising native frp/cloudflared processes. Packaging, administrator console, persistent credential authority, connector installation/enrollment and actual cross-PC NAT behavior are not implemented or verified here. Scoped frps admission now has a concrete adapter and isolated native proof; production provider integration, confirmed binding activation and lifecycle orchestration remain unimplemented. Host metadata persistence is not production authentication. General web apps still need a separate review of origin isolation, cookies, redirects and assets.
