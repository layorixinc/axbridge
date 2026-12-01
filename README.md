# axbridge

Publish local applications through an authenticated gateway and an outbound connector. The complete product is not implemented or deployed. The proposed npm name is not a published-package claim.

## Module structure and contracts

See [ARCHITECTURE.md](ARCHITECTURE.md) for module contracts and implementation gates. Host bridge metadata has a real SQLite adapter; scoped frp admission has a private HTTP hook and native compatibility proof; secrets have a common Windows/macOS/Linux native adapter. Production identity/connector persistence, native process supervision and console still require concrete implementations.

### Selected replacement: internal encrypted vault (design only)

The product direction is now an axbridge-owned encrypted file vault, not mandatory OS keychains. See [the internal vault design](ARCHITECTURE.md#internal-encrypted-vault-redesign--selected-direction-not-implemented). Proposed `key.age` protects a generated age identity with an unlock passphrase; `secrets.age` holds the encrypted credential entries; platform SQLite stores references/policy only. Use a maintained standard age implementation, not custom cryptography.

Default startup requires a hidden local unlock prompt. Unattended startup requires independently injected unlock material through an explicitly configured pipe/file descriptor; saving the plaintext key beside the vault is not meaningful encrypted-at-rest protection. Lost passphrases and valid old-backup rollback have explicit limits in the design.

The native adapter documented below is still the implemented baseline, not the selected final backend. The internal vault, library compatibility, permissions, crash-safe replacement and key lifecycle are not implemented or verified yet. A later implementation cutover will migrate callers and remove the native dependency without silent credential migration/deletion.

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

`src/secrets/native-store.ts` implements `SecretStore` through `createNativeSecretStore` and `@napi-rs/keyring` 2.1.2 asynchronous native calls. Windows uses Credential Manager; macOS uses Keychain; Linux explicitly requires Secret Service, disabling the upstream memory-only keyutils fallback. Linux requires an available/unlocked service (such as GNOME Keyring or another compatible Secret Service) and session D-Bus; headless environments must provision these separately. This library never installs/unlocks a daemon or falls back to plaintext/files/memory. Unsupported OSes and native storage failures reject. Namespaces/references are exact; invalid input fails before entry creation, absent entries return null, and native errors propagate. The 2560-byte UTF-8 value limit is portable across backends. OS-user keychains do not isolate against malicious code running as that same user. No existing credentials are enumerated.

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
| Prior full regression run, before portable secret migration | 54 passed, 0 failed; 199 assertions |
| New real-database HostStore contract tests | 15 passed |
| HostStore live separate-process persistence/CAS | Reopen passed; same revision produced 1 success/1 conflict and durable revision 2 |
| New admission policy/private HTTP hook regressions | 13 passed |
| Actual local frps/frpc OIDC/WS admission | Two owner bindings; invalid JWT, scope/port/type/group spoofing, work-token substitution, stale generation, expiry, revocation and hook outage rejected |
| Windows Credential Manager | 2 native regression scenarios; three separate processes wrote/read/deleted an isolated synthetic secret |
| Portable secret adapter, Windows native run | 3 passed, 37 assertions; separate-process write/read/delete and type checking passed |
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

### Reproduce identity/secret compatibility

Requires Windows Credential Manager, an unlocked macOS Keychain, or an available/unlocked Linux Secret Service with session D-Bus. Bun is required; supported Node.js is needed only for the independent OAuth fixture, not `--secrets-only`.

```sh
bun scripts/verify-identity-compatibility.ts
```

Native regression tests are opt-in so normal unit runs do not require a desktop keychain or trigger unlock prompts:

```sh
AXBRIDGE_TEST_NATIVE_SECRETS=1 bun test test/native-secret-store.test.ts
bun scripts/verify-identity-compatibility.ts --secrets-only
```

In PowerShell, set `$env:AXBRIDGE_TEST_NATIVE_SECRETS = '1'` before the test command instead of using the shell assignment prefix. Portable input-validation tests run by default. Native tests and the multi-process verifier do not skip or substitute storage when an explicitly requested backend is unavailable.

Portability correction: all callers now use the common adapter; the Windows-specific module/API has been removed. The corrected adapter passed 3 scenarios/37 assertions and three-process persistence/deletion on Windows. macOS and Linux native execution, locked-store failures, reboot persistence and compiled-executable native-addon packaging remain unverified. This PC has no installed WSL runtime; no Linux environment or keyring service was installed to manufacture verification.

Observed identity probe: Bun 1.4.2, Node 24.16.0, `openid-client` 6.9.1, `oidc-provider` 9.15.1, `jose` 6.2.19 and `@napi-rs/keyring` 2.1.2. These npm packages are MIT-licensed, but native binaries include separately licensed components: Linux's bundled libdbus is `AFL-2.1 OR GPL-2.0-or-later`. Redistribution must retain/review each platform's bundled third-party notices, not label the entire native payload MIT. The development issuer binds random loopback only, uses temporary in-memory state, and exits with the parent pipe. Synthetic secrets travel through stdin, not arguments/environment/logs; temporary native keychain entries are removed. No existing credentials are enumerated or read.

Important observed limits: oidc-provider warns that Bun is unsupported, so the fixture runs it under Node rather than hiding that warning. Its structured JWT access tokens cannot be introspected or revoked at the issuer endpoints (`unsupported_token_type`); both outcomes are explicitly checked and reported. The agent candidate therefore exercises opaque access tokens for issuer-managed revocation; the connector candidate exercises a resource-bound JWT. Connector JWT revocation still requires durable platform credential checks/invalidation, not signature validation alone. The issuer's development in-memory adapter warning is expected and must not be used in production.

These are component choices/compatibility evidence, not a selected cloud vendor or running authentication service. Browser authorization-code/PKCE callbacks, durable CredentialVerifier/revocation integration, actual provider-to-frp composition, hosted clients and standalone native-addon packaging remain unverified. No runtime gateway authentication is bypassed to run this probe.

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
