import * as client from 'openid-client';
import { createRemoteJWKSet, errors, jwtVerify } from 'jose';
import { createNativeSecretStore } from '../src/secrets/native-store';

function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
async function reject(action: () => Promise<unknown>, matches: (error: unknown) => boolean, label: string) {
  try { await action(); } catch (error) { assert(matches(error), `Unexpected failure: ${label}`); return; }
  throw new Error(`Unexpected acceptance: ${label}`);
}

if (process.argv[2] === '--secret-worker') {
  const [mode, namespace, reference] = process.argv.slice(3);
  assert(mode && namespace && reference, 'Missing worker arguments');
  const input = await new Response(Bun.stdin.stream()).json() as { value: string };
  const store = createNativeSecretStore(namespace);
  if (mode === 'write') await store.set(reference, input.value);
  else if (mode === 'read') assert(await store.get(reference) === input.value, 'Secret did not survive writer exit');
  else if (mode === 'delete') { await store.delete(reference); assert(await store.get(reference) === null, 'Secret deletion failed'); }
  else throw new Error('Unknown worker mode');
  console.log(JSON.stringify({ passed: true, pid: process.pid }));
} else {
  const namespace = `axbridge.compat.${crypto.randomUUID()}`, reference = crypto.randomUUID();
  const store = createNativeSecretStore(namespace), value = crypto.randomUUID();
  const pids: number[] = [];
  try {
    for (const mode of ['write', 'read', 'delete']) {
      // Synthetic secret travels through the anonymous stdin pipe, never argv/environment/logs.
      const child = Bun.spawn([process.execPath, import.meta.path, '--secret-worker', mode, namespace, reference], {
        stdin: 'pipe', stdout: 'pipe', stderr: 'inherit',
      });
      const timer = setTimeout(() => child.kill(), 10_000);
      try {
        child.stdin.write(JSON.stringify({ value })); child.stdin.end();
        const [text, exit] = await Promise.all([new Response(child.stdout).text(), child.exited]);
        assert(exit === 0, `Secret worker failed: ${mode}`);
        const result = JSON.parse(text) as { passed: boolean; pid: number };
        assert(result.passed && result.pid !== process.pid, 'Invalid worker outcome'); pids.push(result.pid);
      } finally { clearTimeout(timer); }
    }
    assert(new Set(pids).size === 3 && await store.get(reference) === null, 'Secret worker isolation/cleanup failed');
    console.log(JSON.stringify({ test: 'native-secret-cross-process', platform: process.platform, passed: true, workerPids: pids }));
  } finally { await store.delete(reference); }
  if (process.argv.includes('--secrets-only')) {
    console.log(JSON.stringify({ test: 'cleanup', temporarySecretsRemoved: true }));
    process.exit(0);
  }

  const identities = [
    { id: 'connector-fixture', secret: crypto.randomUUID(), resource: 'https://connector.axbridge.invalid', scope: 'connector:connect' },
    { id: 'agent-fixture', secret: crypto.randomUUID(), resource: 'https://mcp.axbridge.invalid', scope: 'bridge:access' },
  ];
  const node = Bun.which('node'); assert(node, 'Install supported Node.js for the development-only issuer fixture');
  const issuerProcess = Bun.spawn([node, `${import.meta.dir}/fixtures/identity-issuer.ts`], {
    stdin: 'pipe', stdout: 'pipe', stderr: 'inherit',
  });
  const issuerDeadline = setTimeout(() => issuerProcess.kill(), 25_000);
  try {
    issuerProcess.stdin.write(JSON.stringify(identities) + '\n'); issuerProcess.stdin.flush();
    const reader = issuerProcess.stdout.getReader(), decoder = new TextDecoder();
    let ready = '';
    try {
      while (!ready.includes('\n')) {
        const chunk = await reader.read(); assert(!chunk.done, 'Issuer exited before readiness');
        ready += decoder.decode(chunk.value, { stream: true }); assert(ready.length < 4096, 'Invalid issuer readiness');
      }
    } finally { reader.releaseLock(); }
    const started = JSON.parse(ready.trim()) as { issuer: string; pid: number; runtime: string };
    const { issuer } = started;
    assert(/^http:\/\/127\.0\.0\.1:\d+$/.test(issuer), 'Issuer must remain isolated on loopback');
    console.log(JSON.stringify({ test: 'supported-node-issuer-started', pid: started.pid, runtime: started.runtime }));
    const configurations = [];
    for (const identity of identities) configurations.push(await client.discovery(new URL(issuer), identity.id, identity.secret,
      undefined, { execute: [client.allowInsecureRequests], timeout: 5 }));
    const [connector, agent] = configurations;
    assert(connector && agent, 'Missing discovered clients');
    const jwks = createRemoteJWKSet(new URL(connector.serverMetadata().jwks_uri!), { timeoutDuration: 2000 });
    const tokens: string[] = [];
    for (let index = 0; index < identities.length; index++) {
      const identity = identities[index]!, configuration = configurations[index]!;
      const token = await client.clientCredentialsGrant(configuration, { resource: identity.resource, scope: identity.scope });
      if (identity.id === 'connector-fixture') {
        const verified = await jwtVerify(token.access_token, jwks, { issuer, audience: identity.resource, algorithms: ['RS256'],
          requiredClaims: ['sub', 'exp', 'iat', 'jti'] });
        assert(verified.payload.sub === identity.id && verified.payload.scope === identity.scope, 'Wrong token identity/scope');
      } else {
        const state = await client.tokenIntrospection(configuration, token.access_token);
        assert(state.active && state.client_id === identity.id && state.scope === identity.scope, 'Wrong introspected identity/scope');
      }
      tokens.push(token.access_token);
    }
    console.log(JSON.stringify({ test: 'maintained-issuer-discovery-resource-jwt', passed: true, distinctClients: 2 }));
    const wrongSecret = await client.discovery(new URL(issuer), identities[0]!.id, crypto.randomUUID(),
      undefined, { execute: [client.allowInsecureRequests], timeout: 5 });
    await reject(() => client.clientCredentialsGrant(wrongSecret, { resource: identities[0]!.resource }),
      error => error instanceof client.ResponseBodyError && error.error === 'invalid_client', 'invalid client secret');
    await reject(() => client.clientCredentialsGrant(connector, { resource: identities[1]!.resource }),
      error => error instanceof client.ResponseBodyError && error.error === 'invalid_target', 'cross-client resource');
    await reject(() => jwtVerify(tokens[0]!, jwks, { issuer, audience: identities[1]!.resource, algorithms: ['RS256'] }),
      error => error instanceof errors.JWTClaimValidationFailed && error.claim === 'aud', 'cross-audience JWT');
    const pieces = tokens[0]!.split('.'); pieces[2] = (pieces[2]![0] === 'A' ? 'B' : 'A') + pieces[2]!.slice(1);
    await reject(() => jwtVerify(pieces.join('.'), jwks, { issuer, audience: identities[0]!.resource, algorithms: ['RS256'] }),
      error => error instanceof errors.JWSSignatureVerificationFailed, 'modified JWT signature');
    console.log(JSON.stringify({ test: 'invalid-secret-resource-audience-signature', passed: true }));
    for (const operation of [client.tokenIntrospection, client.tokenRevocation]) {
      await reject(() => operation(connector, tokens[0]!),
        error => error instanceof client.ResponseBodyError && error.error === 'unsupported_token_type', 'issuer JWT lifecycle limitation');
    }
    console.log(JSON.stringify({ test: 'jwt-issuer-lifecycle-limits', introspectionSupported: false, revocationSupported: false,
      requiresAuthorityRevocationChecks: true }));
    await client.tokenRevocation(agent, tokens[1]!);
    const revoked = await client.tokenIntrospection(agent, tokens[1]!);
    assert(!revoked.active, 'Revoked opaque token remains active at issuer');
    const unaffected = await client.clientCredentialsGrant(connector, { resource: identities[0]!.resource, scope: identities[0]!.scope });
    const stillAuthorized = await jwtVerify(unaffected.access_token, jwks, { issuer, audience: identities[0]!.resource, algorithms: ['RS256'] });
    assert(stillAuthorized.payload.sub === identities[0]!.id, 'Other client issuance affected by revocation');
    console.log(JSON.stringify({ test: 'opaque-agent-revocation', passed: true, otherClientStillAuthorized: true }));
    console.log(JSON.stringify({ test: 'summary', passed: true, localOnly: true, productionIdentityProvider: false,
      browserLoginVerified: false, nativeFrpCompositionVerified: false }));
  } finally {
    issuerProcess.stdin.end();
    const exit = await issuerProcess.exited;
    clearTimeout(issuerDeadline);
    assert(exit === 0, 'Issuer cleanup failed');
    console.log(JSON.stringify({ test: 'cleanup', temporaryIssuerStopped: true, temporarySecretsRemoved: true }));
  }
}
