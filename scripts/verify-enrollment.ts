import { mkdtemp, rm, readdir, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as z from 'zod/v4';
import * as client from 'openid-client';
import { openCredentialStore } from '../src/storage/credential-store';
import { createCredentialAuthority } from '../src/identity/authority';
import { credentialPrincipalId } from '../src/identity/records';
import { createVault, openVault, type Vault } from '../src/secrets/vault';
import { createConnectorStore } from '../src/storage/connector-store';
import { createEnrollmentService } from '../src/connector/enrollment-service';
import { createEnrollmentServer } from '../src/connector/enrollment-server';
import { createOidcConnectorIssuer, protectedIssuerFetch } from '../src/connector/issuer';
import { enrollConnector, renewConnector } from '../src/connector/client';
import { EnrollmentError } from '../src/connector/enrollment-records';
import { ConnectorCredentialSchema } from '../src/wire/contracts';

function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
async function ready(stream: ReadableStream<Uint8Array>) {
  const reader = stream.getReader(); let text = '';
  try { while (!text.includes('\n')) { const next = await reader.read(); assert(!next.done, 'Issuer exited before readiness'); text += new TextDecoder().decode(next.value); assert(text.length < 4096, 'Invalid issuer readiness'); } }
  finally { reader.releaseLock(); }
  return z.object({ issuer: z.string(), pid: z.number(), node: z.string() }).parse(JSON.parse(text));
}
if (process.argv[2] === '--worker') {
  const mode = process.argv[3];
  if (mode === 'redeem') {
    const input = z.object({ path: z.string(), token: z.string() }).parse(await new Response(Bun.stdin.stream()).json());
    const catalog = openCredentialStore(input.path);
    try {
      try { catalog.enrollments.redeem(input.token, Date.now()); console.log(JSON.stringify({ won: true, pid: process.pid })); }
      catch (error) { if (!(error instanceof EnrollmentError) || error.status !== 409) throw error; console.log(JSON.stringify({ won: false, pid: process.pid })); }
    } finally { catalog.close(); }
  } else if (mode === 'renew') {
    const input = z.object({ directory: z.string(), passphrase: z.string() }).parse(await new Response(Bun.stdin.stream()).json());
    const vault = await openVault(input), store = createConnectorStore(vault, 'connector-registration');
    try {
      await renewConnector({ store, signal: AbortSignal.timeout(15000), allowLoopbackHttp: true });
      const configuration = await store.read(), credential = await store.readCredential(); assert(configuration && credential, 'Worker persistence missing');
      console.log(JSON.stringify({ passed: true, pid: process.pid, credentialId: credential.credentialId, endpoint: configuration.localEndpoint }));
    } finally { await store.close(); await vault.close(); }
  } else throw new Error('Unknown enrollment worker');
} else {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-enrollment-live-'));
  const catalogPath = join(root, 'catalog.sqlite'), hostDirectory = join(root, 'host-vault'), connectorDirectory = join(root, 'connector-vault');
  const hostPassphrase = crypto.randomUUID(), connectorPassphrase = crypto.randomUUID();
  const initialToken = crypto.randomUUID(), ownerId = 'enrollment-owner', ownerSecret = crypto.randomUUID();
  const node = Bun.which('node'); assert(node, 'Supported Node is required for the isolated issuer');
  const issuerProcess = Bun.spawn([node, `${import.meta.dir}/fixtures/enrollment-issuer.ts`], { stdin: 'pipe', stdout: 'pipe', stderr: 'inherit' });
  issuerProcess.stdin.write(JSON.stringify({ initialToken, ownerId, ownerSecret }) + '\n'); issuerProcess.stdin.flush();
  const watchdog = setTimeout(() => issuerProcess.kill(), 170000);
  let hostVault: Vault | undefined, connectorVault: Vault | undefined;
  let runtime: Awaited<ReturnType<typeof start>> | undefined;
  const sensitive: string[] = [initialToken, ownerSecret, hostPassphrase, connectorPassphrase];
  const children = new Set<ReturnType<typeof Bun.spawn>>();
  let issuer = '', ownerAuthorization = '', jwksUrl = '';
  const connectorResource = 'https://connector.axbridge.invalid', managementResource = 'https://management.axbridge.invalid';
  const owner = { issuer: 'https://owner.example', subject: 'owner-a' };
  const bridges = { get: (id: string) => id === 'alpha' ? { id, ownerId: credentialPrincipalId(owner), connectorId: 'connector-alpha', desiredState: 'unpublished' as const, revision: 1 } : null };
  async function start(port = 0) {
    assert(hostVault, 'Host vault is not unlocked');
    const catalog = openCredentialStore(catalogPath);
    const authority = createCredentialAuthority({ store: catalog, allowLoopbackHttp: true, sweepIntervalMs: 50, trust: [
      { use: 'agent', issuer, audience: managementResource, jwksUrl, algorithms: ['RS256'] },
      { use: 'connector', issuer, audience: connectorResource, jwksUrl, algorithms: ['RS256'] },
    ] });
    try {
      const issuerAdapter = await createOidcConnectorIssuer({ issuer, resource: connectorResource, initialAccessTokenRef: 'issuer-registration-token', vault: hostVault, allowLoopbackHttp: true });
      const service = createEnrollmentService({ catalog, enrollments: catalog.enrollments, authority, bridges, vault: hostVault, issuer: issuerAdapter });
      const http = createEnrollmentServer({ service, publicOrigin: 'http://127.0.0.1', port, allowLoopbackHttp: true });
      return { catalog, authority, service, http, async close() { await http.close(); authority.close(); catalog.close(); } };
    } catch (error) { authority.close(); catalog.close(); throw error; }
  }
  async function post(path: string, authorization: string, body: unknown) {
    assert(runtime, 'Runtime missing');
    return fetch(runtime.http.url + path, { method: 'POST', headers: { authorization, 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(15000) });
  }
  const invitationSchema = z.object({ version: z.literal(1), operationId: z.uuid(), enrollmentToken: z.string(), expiresAt: z.number() }).strict();
  async function invite() {
    const response = await post('/enrollments', ownerAuthorization, { version: 1, requestId: crypto.randomUUID(), bridgeId: 'alpha', ttlSeconds: 60 });
    assert(response.status === 201, `Invitation creation failed (${response.status}): ${await response.clone().text()}`);
    const result = invitationSchema.parse(await response.json()); sensitive.push(result.enrollmentToken); return result;
  }
  async function worker(mode: string, input: unknown) {
    const child = Bun.spawn([process.execPath, import.meta.path, '--worker', mode], { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe' }); children.add(child);
    child.stdin.write(JSON.stringify(input)); child.stdin.end(); const timer = setTimeout(() => child.kill(), 25000);
    try {
      const [text, error, exit] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
      assert(exit === 0, `Enrollment worker failed: ${error}`); return JSON.parse(text) as unknown;
    } finally { clearTimeout(timer); children.delete(child); }
  }
  try {
    const started = await ready(issuerProcess.stdout); issuer = started.issuer;
    const transport = protectedIssuerFetch(issuer, true);
    const ownerClient = await client.discovery(new URL(issuer), ownerId, ownerSecret, undefined,
      { [client.customFetch]: transport, execute: [client.allowInsecureRequests], timeout: 5 });
    const metadata = ownerClient.serverMetadata(); assert(metadata.jwks_uri && new URL(metadata.jwks_uri).origin === issuer, 'Unexpected JWKS origin'); jwksUrl = metadata.jwks_uri;
    const ownerToken = await client.clientCredentialsGrant(ownerClient, { resource: managementResource, scope: 'bridge:manage' });
    ownerAuthorization = `Bearer ${ownerToken.access_token}`; sensitive.push(ownerToken.access_token);
    hostVault = await createVault({ directory: hostDirectory, passphrase: hostPassphrase }); await hostVault.set('issuer-registration-token', initialToken);
    runtime = await start();
    const ownerProof = await runtime.authority.inspectIssuerToken('agent', ownerToken.access_token); assert(ownerProof, 'Owner issuer proof rejected');
    runtime.catalog.register({ credentialId: 'owner-credential', issuer, subject: ownerProof.sub, tokenId: ownerProof.jti, owner,
      use: 'agent', audience: managementResource, capabilities: ['bridge:manage'], bridgeIds: ['alpha'], expiresAt: ownerProof.exp * 1000 });
    let unprotectedDenied = false;
    try { await client.dynamicClientRegistration(new URL(issuer), { grant_types: ['client_credentials'], response_types: [], redirect_uris: [], scope: 'connector:connect' },
      undefined, { [client.customFetch]: transport, execute: [client.allowInsecureRequests] }); } catch { unprotectedDenied = true; }
    assert(unprotectedDenied, 'Issuer allowed unprotected dynamic registration');
    const first = await invite();
    const concurrent = await Promise.all([worker('redeem', { path: catalogPath, token: first.enrollmentToken }), worker('redeem', { path: catalogPath, token: first.enrollmentToken })]);
    const claims = concurrent.map(value => z.object({ won: z.boolean(), pid: z.number() }).parse(value));
    assert(claims.filter(value => value.won).length === 1 && claims[0]!.pid !== claims[1]!.pid, 'Cross-process capability consumed twice');
    const revokeFirst = await post(`/enrollments/${first.operationId}/revoke`, ownerAuthorization, { version: 1 }); assert(revokeFirst.ok, 'First registration cleanup failed');
    const firstCleanup = z.object({ revoked: z.literal(true), issuerCleanup: z.literal('deleted') }).parse(await revokeFirst.json()); assert(firstCleanup.revoked, 'First client not revoked');
    console.log(JSON.stringify({ test: 'protected-real-issuer-and-independent-redemption', passed: true, issuerPid: started.pid, workerPids: claims.map(value => value.pid) }));

    const offered = await invite();
    connectorVault = await createVault({ directory: connectorDirectory, passphrase: connectorPassphrase });
    const local = createConnectorStore(connectorVault, 'connector-registration');
    const endpoint = 'http://127.0.0.1:5555/mcp'; // Consent metadata only: no traffic or publication to an existing app.
    const configuration = await enrollConnector({ hostOrigin: runtime.http.url, enrollmentToken: offered.enrollmentToken,
      approvedEndpoint: endpoint, store: local, signal: AbortSignal.timeout(15000), allowLoopbackHttp: true });
    const old = await local.readCredential(); assert(old && configuration.localEndpoint === endpoint, 'Approved endpoint changed'); sensitive.push(old.accessToken, old.clientSecret);
    const oldLease = await runtime.authority.verify({ use: 'connector', token: old.accessToken }); assert(oldLease && oldLease.principal.id === credentialPrincipalId(owner), 'Issued connector credential not authorized');
    assert(runtime.catalog.enrollments.get(offered.operationId)?.state === 'registered', 'Registration was not durable');
    await local.close(); await connectorVault.close();
    const renewed = z.object({ passed: z.literal(true), pid: z.number(), credentialId: z.string(), endpoint: z.string() }).parse(await worker('renew', { directory: connectorDirectory, passphrase: connectorPassphrase }));
    assert(renewed.endpoint === endpoint && renewed.credentialId !== old.credentialId && oldLease.revoked.aborted, 'Independent renewal failed to rotate/revoke');
    connectorVault = await openVault({ directory: connectorDirectory, passphrase: connectorPassphrase });
    const reopened = createConnectorStore(connectorVault, 'connector-registration'), current = await reopened.readCredential(); assert(current && current.credentialId === renewed.credentialId, 'Renewed bundle not persisted'); sensitive.push(current.accessToken);
    console.log(JSON.stringify({ test: 'consent-vault-reopen-independent-oauth-renewal', passed: true, renewPid: renewed.pid, registeredNotReady: true }));

    const port = Number(new URL(runtime.http.url).port); await runtime.close(); runtime = undefined; await hostVault.close();
    hostVault = await openVault({ directory: hostDirectory, passphrase: hostPassphrase }); runtime = await start(port);
    const spent = await post('/enrollments/redeem', `Enrollment ${offered.enrollmentToken}`, { version: 1 }); assert(spent.status === 409, 'Restart revived a spent capability'); await spent.body?.cancel();
    const active = await runtime.authority.verify({ use: 'connector', token: current.accessToken }); assert(active, 'Restart lost approved connector metadata');
    const connectorClient = await client.discovery(new URL(issuer), current.clientId, current.clientSecret, undefined,
      { [client.customFetch]: transport, execute: [client.allowInsecureRequests], timeout: 5 });
    const unregisteredFresh = await client.clientCredentialsGrant(connectorClient, { resource: connectorResource, scope: 'connector:connect' }); sensitive.push(unregisteredFresh.access_token);
    const revoked = await post(`/enrollments/${offered.operationId}/revoke`, ownerAuthorization, { version: 1 });
    const cleanupResult = z.object({ revoked: z.literal(true), issuerCleanup: z.literal('deleted') }).parse(await revoked.json()); assert(revoked.ok && cleanupResult.revoked && active.revoked.aborted, 'Owner revoke failed');
    const reentry = await post('/connectors/renew', `Bearer ${unregisteredFresh.access_token}`, { version: 1 }); assert(reentry.status === 403, 'Revoked connector revived via fresh JWT'); await reentry.body?.cancel();
    let deleted = false; try { await client.clientCredentialsGrant(connectorClient, { resource: connectorResource, scope: 'connector:connect' }); } catch { deleted = true; }
    assert(deleted, 'Issuer client was not actually removed');
    console.log(JSON.stringify({ test: 'host-restart-spent-token-and-owner-client-revocation', passed: true }));

    const requestId = crypto.randomUUID();
    const before = z.object({ created: z.number() }).parse(await (await fetch(issuer + '/__fixture/stats', { headers: { authorization: `Bearer ${initialToken}` } })).json());
    await fetch(issuer + '/__fixture/drop-next', { method: 'POST', headers: { authorization: `Bearer ${initialToken}` } });
    const uncertain = await post('/enrollments', ownerAuthorization, { version: 1, requestId, bridgeId: 'alpha', ttlSeconds: 60 }); assert(uncertain.status === 503, 'Lost issuer response reported success'); await uncertain.body?.cancel();
    assert(runtime.catalog.enrollments.get(requestId)?.state === 'indeterminate', 'Uncertain issuer state was not durable');
    const replay = await post('/enrollments', ownerAuthorization, { version: 1, requestId, bridgeId: 'alpha', ttlSeconds: 60 }); assert(replay.status === 409, 'Uncertain registration POST was replayed'); await replay.body?.cancel();
    const after = z.object({ created: z.number() }).parse(await (await fetch(issuer + '/__fixture/stats', { headers: { authorization: `Bearer ${initialToken}` } })).json());
    assert(after.created === before.created + 1, 'Fault injection did not follow exactly one real issuer creation');
    const cancel = await post(`/enrollments/${requestId}/revoke`, ownerAuthorization, { version: 1 });
    const unknown = z.object({ revoked: z.literal(true), issuerCleanup: z.literal('unknown') }).parse(await cancel.json()); assert(unknown.revoked, 'Unknown issuer operation could not be locally revoked');
    console.log(JSON.stringify({ test: 'actual-lost-issuer-response-no-replay-no-fake-cleanup', passed: true }));
    await reopened.close(); await connectorVault.close(); connectorVault = undefined;
    await runtime.close(); runtime = undefined; await hostVault.close(); hostVault = undefined;
    async function inspect(directory: string): Promise<void> {
      for (const item of await readdir(directory, { withFileTypes: true })) {
        const path = join(directory, item.name); if (item.isDirectory()) await inspect(path);
        else { const bytes = await readFile(path); for (const value of sensitive) assert(!bytes.includes(Buffer.from(value)), 'Plaintext secret leaked to fixture storage'); }
      }
    }
    await inspect(root);
    console.log(JSON.stringify({ test: 'summary', passed: true, maintainedIssuerAndVault: true, plaintextArtifacts: false, nativeTunnelStarted: false, localOnly: true }));
  } finally {
    for (const child of children) { child.kill(); await child.exited; }
    await runtime?.close(); await connectorVault?.close(); await hostVault?.close();
    issuerProcess.stdin.end();
    const exit = await issuerProcess.exited; clearTimeout(watchdog); assert(exit === 0, 'Issuer fixture cleanup failed');
    await rm(root, { recursive: true, force: true });
    console.log(JSON.stringify({ test: 'cleanup', temporaryVaultsCatalogAndIssuerRemoved: true }));
  }
}
