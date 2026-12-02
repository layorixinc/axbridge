// Real released Keycloak, isolated imported realm/H2 state. Never starts an existing deployment.
import { cp, mkdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import * as z from 'zod/v4';
import * as oidc from 'openid-client';
import { decodeJwt } from 'jose';
import { createKeycloakRealm } from '../../src/identity/keycloak';
import { createOidcConnectorIssuer, protectedIssuerFetch, IssuerProvisionError } from '../../src/connector/issuer';
import type { IssuerClient } from '../../src/connector/enrollment-records';
import { createVault } from '../../src/secrets/vault';
import { privateDirectory, writePrivate } from '../../src/secrets/vault-files';
import { freePort, until, boundedJson } from '../../src/tunnel/native-http';

function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
export async function startKeycloakFixture(distribution: string, root: string, ownerSecret: string) {
  const home = await privateDirectory(join(root, 'keycloak'), true), source = resolve(distribution);
  await cp(join(source, 'lib'), join(home, 'lib'), { recursive: true });
  await mkdir(join(home, 'providers'));
  await mkdir(join(home, 'conf')); await cp(join(source, 'conf/cache-ispn.xml'), join(home, 'conf/cache-ispn.xml'));
  await writePrivate(join(home, 'conf/keycloak.conf'), Buffer.from(''));
  const data = await privateDirectory(join(home, 'data'), true);
  const imports = await privateDirectory(join(data, 'import'), true);
  const adminSecret = crypto.randomUUID();
  const realm = createKeycloakRealm({ realm: 'axbridge-proof', ownerClientId: 'cli-owner', ownerClientSecret: ownerSecret,
    ownerAudience: 'https://management.axbridge.invalid', connectorAudience: 'https://connector.axbridge.invalid', connectorTtlSeconds: 24 });
  // This realm-local provisioning identity is test-only; the production profile imports no admin.
  const manager = { ...realm.clients[0]!, clientId: 'proof-manager', secret: adminSecret, defaultClientScopes: ['kc-admin-api'],
    serviceAccountsEnabled: true, fullScopeAllowed: true, protocolMappers: [{
      name: 'Test-only realm client administration', protocol: 'openid-connect', protocolMapper: 'oidc-usermodel-client-role-mapper',
      config: { 'usermodel.clientRoleMapping.clientId': 'realm-management', 'claim.name': 'resource_access.realm-management.roles',
        multivalued: 'true', 'jsonType.label': 'String', 'access.token.claim': 'true', 'id.token.claim': 'false' },
    }] };
  await writePrivate(join(imports, 'axbridge-proof-realm.json'), Buffer.from(JSON.stringify({ ...realm, sslRequired: 'external',
    clientScopes: [...realm.clientScopes, { name: 'kc-admin-api', protocol: 'openid-connect',
      attributes: { 'include.in.token.scope': 'true' }, protocolMappers: [{
        name: 'Test-only admin audience', protocol: 'openid-connect', protocolMapper: 'oidc-admin-api-audience-mapper',
        config: { 'access.token.claim': 'true' },
      }] }],
    clients: [...realm.clients, manager], users: [{ username: 'service-account-proof-manager', enabled: true,
      serviceAccountClientId: 'proof-manager', clientRoles: { 'realm-management': ['manage-clients'] } }] })));
  const java = Bun.which('java'); assert(java, 'Supported Java runtime required for Keycloak proof');
  const port = await freePort(), managementPort = await freePort(), issuer = `http://127.0.0.1:${port}/realms/axbridge-proof`;
  const args = ['-Xms64m', '-Xmx512m', '--add-opens=java.base/java.lang=ALL-UNNAMED',
    '-Djava.util.logging.manager=org.jboss.logmanager.LogManager',
    '-Dquarkus-log-max-startup-records=10000', '-Dpicocli.disable.closures=true',
    '-Djava.util.concurrent.ForkJoinPool.common.threadFactory=io.quarkus.bootstrap.forkjoin.QuarkusForkJoinWorkerThreadFactory',
    `-Dkc.home.dir=${home}`, `-Djboss.server.config.dir=${join(home, 'conf')}`, '-cp', join(home, 'lib/quarkus-run.jar'),
    'io.quarkus.bootstrap.runner.QuarkusEntryPoint', 'start-dev', '--http-host=127.0.0.1', `--http-port=${port}`,
    '--http-management-host=127.0.0.1', `--http-management-port=${managementPort}`, '--import-realm'];
  let process: ReturnType<typeof Bun.spawn> | undefined, logs = '', drains: Promise<unknown> = Promise.resolve();
  function spawn(built = false) {
    process = Bun.spawn([java!, ...(built ? ['-Dkc.config.built=true'] : []), ...args], { stdout: 'pipe', stderr: 'pipe', stdin: 'ignore' });
    const collect = async (stream: ReadableStream<Uint8Array>) => { for await (const bytes of stream) logs = (logs + new TextDecoder().decode(bytes)).slice(-32768); };
    drains = Promise.all([collect(process.stdout as ReadableStream<Uint8Array>), collect(process.stderr as ReadableStream<Uint8Array>)]);
  }
  async function close() {
    if (!process) return;
    if (process.exitCode === null && process.signalCode === null) process.kill();
    await process.exited; await drains;
  }
  async function start() {
    logs = ''; spawn(); let relaunched = false;
    await until(async () => {
      if (process!.exitCode === 10 && !relaunched) { await drains; relaunched = true; spawn(true); }
      if (process!.exitCode !== null || process!.signalCode !== null) throw new Error('Isolated Keycloak startup failed');
      try { const response = await fetch(issuer + '/.well-known/openid-configuration', { signal: AbortSignal.timeout(1000) });
        const ready = response.ok; await response.body?.cancel(); return ready;
      } catch { return false; }
    }, new AbortController().signal, 180000);
  }
  try {
    await start();
    const transport = protectedIssuerFetch(issuer, true);
    const requestOptions = { [oidc.customFetch]: transport, execute: [oidc.allowInsecureRequests] };
    const admin = await oidc.discovery(new URL(issuer), 'proof-manager', adminSecret, undefined, requestOptions);
    async function initialToken(count: number) {
      const token = await oidc.clientCredentialsGrant(admin, {});
      const response = await fetch(`http://127.0.0.1:${port}/admin/realms/axbridge-proof/clients-initial-access`, {
        method: 'POST', headers: { authorization: `Bearer ${token.access_token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ count, expiration: 300 }), signal: AbortSignal.timeout(5000), redirect: 'error',
      });
      if (response.status !== 200 && response.status !== 201) {
        await response.body?.cancel();
        throw new Error('Initial registration token provisioning denied: ' + response.status
          + '; assigned client roles=' + JSON.stringify(decodeJwt(token.access_token).resource_access));
      }
      return z.object({ token: z.string().min(1) }).passthrough().parse(await boundedJson(response)).token;
    }
    const registrationEndpoint = admin.serverMetadata().registration_endpoint; assert(registrationEndpoint, 'Missing Keycloak registration endpoint');
    for (const authorization of [undefined, 'Bearer invalid-proof-credential']) {
      const response = await fetch(registrationEndpoint, { method: 'POST', headers: { 'content-type': 'application/json', ...(authorization ? { authorization } : {}) },
        body: JSON.stringify({ client_name: 'must-not-register', grant_types: ['client_credentials'] }), signal: AbortSignal.timeout(5000), redirect: 'error' });
      assert(response.status === 401 || response.status === 403, 'Unprotected client registration accepted'); await response.body?.cancel();
    }
    const vault = await createVault({ directory: join(root, 'keycloak-manager-vault'), passphrase: crypto.randomUUID() });
    try {
      await vault.set('registration', await initialToken(1));
      const provider = await createOidcConnectorIssuer({ issuer, resource: 'https://connector.axbridge.invalid', initialAccessTokenRef: 'registration', vault, allowLoopbackHttp: true });
      let registered: IssuerClient | undefined;
      const provisioned = await provider.provision(crypto.randomUUID(), value => { registered = value; });
      const claims = decodeJwt(provisioned.accessToken);
      assert(claims.typ === 'Bearer' && claims.azp === provisioned.clientId && claims.client_id === provisioned.clientId
        && claims.aud === 'https://connector.axbridge.invalid' && claims.scope === 'connector:connect', 'Keycloak connector token profile mismatch');
      const connector = await oidc.discovery(new URL(issuer), provisioned.clientId, provisioned.clientSecret, undefined, requestOptions);
      try {
        const escalation = await oidc.clientCredentialsGrant(connector, { scope: 'bridge:manage bridge:access' });
        assert(!String(decodeJwt(escalation.access_token).scope ?? '').includes('bridge:'), 'Connector gained owner scopes');
      } catch (error) { if (!(error instanceof oidc.ResponseBodyError) || error.error !== 'invalid_scope') throw error; }
      assert(registered, 'Registration ownership receipt missing');
      await provider.remove(registered);
      let deleted = false;
      try { await oidc.clientCredentialsGrant(connector, { scope: 'connector:connect' }); }
      catch (error) { if (error instanceof oidc.ResponseBodyError && error.error === 'invalid_client') deleted = true; else throw error; }
      assert(deleted, 'Deleted connector client still minted tokens');
      let exhausted = false;
      try { await provider.provision(crypto.randomUUID(), () => {}); }
      catch (error) { if (error instanceof IssuerProvisionError && error.outcome === 'rejected') exhausted = true; else throw error; }
      assert(exhausted, 'Consumed initial access token registered another client');
    } finally { await vault.close(); }
    const registrationToken = await initialToken(4);
    console.log(JSON.stringify({ test: 'keycloak-protected-registration-scopes-delete-and-count-limit', passed: true, javaPid: process!.pid }));
    return { issuer, registrationToken, close, async restart() { await close(); await start();
      console.log(JSON.stringify({ test: 'keycloak-persistent-realm-restart', passed: true, javaPid: process!.pid })); } };
  } catch (error) {
    await close();
    // Synthetic provisioning secrets still never appear in failure output.
    console.error(logs.replaceAll(ownerSecret, '[redacted]').replaceAll(adminSecret, '[redacted]'));
    throw error;
  }
}
