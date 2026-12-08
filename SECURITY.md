# Security policy

axbridge puts a local app on the internet, so security reports are taken seriously.

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** on [layorixinc/axbridge](https://github.com/layorixinc/axbridge/security/advisories/new). Do not open a public issue for a vulnerability.

Please include the affected version (`bunx @layorixinc/axbridge --version`), the component (host, gateway, connector, setup wizard, identity), steps to reproduce and the impact you observed. Never include real passphrases, tokens or private app data; use synthetic values.

You will get an acknowledgement in the advisory thread. Fixes are released as a new npm version and noted in [CHANGELOG.md](CHANGELOG.md).

## Supported versions

Only the latest published version receives security fixes.

## Scope

In scope: authentication and authorization (owner/member sign-in, OAuth, API keys, enrollment tokens, one-time app-view links), bridge routing and isolation, the connector and frp admission, cookie and framing rules on app hosts, and handling of secrets in the vault and logs.

Out of scope: the security of the apps you publish (axbridge does not add authorization inside them), your Cloudflare or DNS configuration, and the documented limits in [docs/limits.md](docs/limits.md).
