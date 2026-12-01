import { mkdtemp, rm, readdir, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as z from 'zod/v4';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { openCredentialStore } from '../src/storage/credential-store';
import { createCredentialAuthority } from '../src/identity/authority';
import { credentialPrincipalId } from '../src/identity/records';
import { startHostGateway } from '../src/app/host';

function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
async function bounded<T>(promise: Promise<T>, label: string) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try { return await Promise.race([promise, new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(label)), 5000); })]); }
  finally { clearTimeout(timer); }
}
if (process.argv[2] === '--worker') {
  const mode = process.argv[3], path = process.argv[4]; assert(path && ['revoke', 'restart-denial'].includes(mode!), 'Missing worker arguments');
  const input = z.object({ issuer: z.string(), credentialId: z.string(), token: z.string() }).parse(await new Response(Bun.stdin.stream()).json());
  const store = openCredentialStore(path);
  const authority = createCredentialAuthority({ store, allowLoopbackHttp: true,
    trust: [{ use: 'agent', issuer: input.issuer, audience: 'urn:live:agent', jwksUrl: input.issuer + '/jwks', algorithms: ['RS256'] }] });
  try {
    if (mode === 'revoke') store.revoke(input.credentialId);
    const record = store.get(input.credentialId);
    assert(record && record.revokedAt !== null, 'Persistent revoked credential missing');
    if (mode === 'restart-denial') assert(await authority.verify({ use: 'agent', authorization: `Bearer ${input.token}` }) === null, 'Restart revived revoked token');
    console.log(JSON.stringify({ passed: true, pid: process.pid }));
  } finally { authority.close(); store.close(); }
} else {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-authority-live-')), path = join(root, 'credentials.sqlite');
  const cleanup: Array<() => void | Promise<void>> = [];
  const tokens = new Map<string, string>();
  try {
    const keys = await generateKeyPair('RS256'), jwk = { ...await exportJWK(keys.publicKey), kid: 'live-key', use: 'sig', alg: 'RS256' };
    const issuerServer = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch(request) {
      return new URL(request.url).pathname === '/jwks' ? Response.json({ keys: [jwk] }) : new Response(null, { status: 404 });
    } }); cleanup.push(async () => { await issuerServer.stop(true); });
    const issuer = `http://127.0.0.1:${issuerServer.port}`;
    const store = openCredentialStore(path); cleanup.push(() => store.close());
    const authority = createCredentialAuthority({ store, allowLoopbackHttp: true, sweepIntervalMs: 50, trust: [
      { use: 'agent', issuer, audience: 'urn:live:agent', jwksUrl: issuer + '/jwks', algorithms: ['RS256'] },
      { use: 'connector', issuer, audience: 'urn:live:connector', jwksUrl: issuer + '/jwks', algorithms: ['RS256'] },
    ] }); cleanup.push(() => authority.close());
    const owner = { issuer: 'https://owner.example', subject: 'owner-a' };
    async function register(id: string, options: { bridge?: string; owner?: string; manageOnly?: boolean; connector?: boolean; expiresAt?: number } = {}) {
      const purpose = options.connector ? 'connector' as const : 'agent' as const;
      const capabilities = options.connector ? ['connector:connect' as const] : options.manageOnly ? ['bridge:manage' as const] : ['bridge:access' as const];
      const audience = purpose === 'agent' ? 'urn:live:agent' : 'urn:live:connector';
      store.register({ credentialId: id, issuer, subject: `service-${id}`, tokenId: `token-${id}`, owner: { ...owner, subject: options.owner ?? owner.subject },
        use: purpose, audience, capabilities, bridgeIds: [options.bridge ?? 'alpha'], expiresAt: options.expiresAt ?? Date.now() + 120_000 });
      const token = await new SignJWT({ scope: capabilities.join(' '), ownerId: credentialPrincipalId(owner) })
        .setProtectedHeader({ alg: 'RS256', kid: jwk.kid, typ: 'at+jwt' }).setIssuer(issuer).setSubject(`service-${id}`)
        .setJti(`token-${id}`).setAudience(audience).setIssuedAt().setExpirationTime('2m').sign(keys.privateKey);
      tokens.set(id, token); return token;
    }
    await register('owner'); await register('peer'); await register('stranger', { owner: 'owner-b' });
    await register('wrong-bridge', { bridge: 'beta' }); await register('manage-only', { manageOnly: true }); await register('connector', { connector: true });
    let contacts = 0, mutations = 0, stopped = Promise.withResolvers<void>();
    const committedWrites = (): number => mutations;
    const upstream = Bun.serve({ hostname: '127.0.0.1', port: 0, idleTimeout: 0, fetch(request) {
      contacts++;
      if (request.method === 'POST') { mutations++; return Response.json({ committed: true }); }
      if (new URL(request.url).searchParams.has('stream')) {
        const completion = stopped;
        return new Response(new ReadableStream({ start(controller) { controller.enqueue(new TextEncoder().encode('data: synthetic\n\n')); }, cancel() { completion.resolve(); } }),
          { headers: { 'content-type': 'text/event-stream' } });
      }
      return Response.json({ ownerDocument: true });
    } }); cleanup.push(async () => { await upstream.stop(true); });
    const invalidated = new AbortController();
    const host = await startHostGateway({ role: 'host', publicOrigin: 'https://gateway.test', listen: { hostname: '127.0.0.1', port: 0 }, stateDirectory: root,
      limits: { maxConcurrent: 8, maxBodyBytes: 4096, maxDurationMs: 10_000 } }, {
      credentials: authority,
      bridges: { get: id => id === 'alpha' ? { id, ownerId: credentialPrincipalId(owner), connectorId: 'connector-a', desiredState: 'published', revision: 1 } : null },
      bindings: { get: id => id === 'alpha' ? { binding: { bridgeId: id, connectorId: 'connector-a', generation: 1, bridgeRevision: 1,
        forwardPort: upstream.port!, upstream: `http://127.0.0.1:${upstream.port}/mcp` }, invalidated: invalidated.signal } : null },
    }); cleanup.push(() => host.close());
    const url = `http://127.0.0.1:${host.address.port}/b/alpha/mcp`;
    const request = (id: string, method = 'GET', stream = false) => fetch(url + (stream ? '?stream=1' : ''), {
      method, headers: { host: 'gateway.test', authorization: `Bearer ${tokens.get(id)!}`, 'x-user-id': credentialPrincipalId(owner) }, signal: AbortSignal.timeout(10_000),
    });
    for (const id of ['stranger', 'wrong-bridge', 'manage-only', 'connector']) {
      const response = await request(id, 'POST'); assert(response.status === 401, 'Wrong identity/purpose/scope admitted'); await response.body?.cancel();
    }
    assert(contacts === 0 && mutations === 0, 'Forbidden call contacted/mutated upstream');
    const allowed = await request('owner', 'POST'); assert(allowed.ok, 'Owner write denied'); await allowed.body?.cancel(); assert(committedWrites() === 1, 'Owner write did not occur exactly once');
    console.log(JSON.stringify({ test: 'real-authority-owner-purpose-bridge-scope', passed: true, forbiddenUpstreamContacts: 0, committedWrites: mutations }));
    async function stream(id: string) {
      stopped = Promise.withResolvers<void>(); const response = await request(id, 'GET', true); assert(response.ok && response.body, 'Stream admission failed');
      const reader = response.body.getReader(); await bounded(reader.read(), 'Stream did not start');
      cleanup.push(async () => { await reader.cancel().catch(() => {}); }); return { completion: stopped.promise };
    }
    async function worker(mode: 'revoke' | 'restart-denial', credentialId: string) {
      const child = Bun.spawn([process.execPath, import.meta.path, '--worker', mode, path], { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe' });
      child.stdin.write(JSON.stringify({ issuer, credentialId, token: tokens.get(credentialId)! })); child.stdin.end();
      const timer = setTimeout(() => child.kill(), 10_000);
      try {
        const [text, error, exit] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
        assert(exit === 0, `Authority worker failed: ${error}`);
        const result = z.object({ passed: z.literal(true), pid: z.number() }).parse(JSON.parse(text));
        assert(result.pid !== process.pid, 'Worker was not independent'); return result.pid;
      } finally { clearTimeout(timer); }
    }
    const ownerFlow = await stream('owner'), localStart = Date.now();
    authority.revoke('owner');
    await bounded(ownerFlow.completion, 'Local revocation did not stop upstream');
    const peer = await request('peer'); assert(peer.ok, 'Revocation affected another credential'); await peer.body?.cancel();
    const deniedOwner = await request('owner', 'POST'); assert(deniedOwner.status === 401, 'Revoked credential forwarded'); await deniedOwner.body?.cancel();
    assert(committedWrites() === 1, 'Revocation replayed or admitted a write');
    console.log(JSON.stringify({ test: 'local-revocation-active-stream', passed: true, observedCompletionMs: Date.now() - localStart }));
    const peerFlow = await stream('peer'), revokerPid = await worker('revoke', 'peer');
    await bounded(peerFlow.completion, 'Out-of-process revocation was not observed');
    const deniedPeer = await request('peer'); assert(deniedPeer.status === 401, 'External revocation ignored'); await deniedPeer.body?.cancel();
    console.log(JSON.stringify({ test: 'cross-process-catalog-revocation', passed: true, revokerPid }));
    await register('short', { expiresAt: Date.now() + 1000 });
    const shortFlow = await stream('short'); await bounded(shortFlow.completion, 'Catalog expiry did not stop upstream');
    const deniedExpired = await request('short'); assert(deniedExpired.status === 401, 'Expired policy forwarded'); await deniedExpired.body?.cancel();
    console.log(JSON.stringify({ test: 'catalog-expiry-active-stream', passed: true }));
    await register('loss'); const lossFlow = await stream('loss');
    store.close(); await bounded(lossFlow.completion, 'Authority store loss did not stop upstream');
    const unavailable = await request('loss'); assert(unavailable.status === 503, 'Store loss allowed fallback'); await unavailable.body?.cancel();
    authority.close();
    const restartPid = await worker('restart-denial', 'owner');
    console.log(JSON.stringify({ test: 'store-loss-and-restart-persistent-revocation', passed: true, restartPid }));
    for (const name of await readdir(root)) {
      const bytes = await readFile(join(root, name));
      for (const token of tokens.values()) assert(!bytes.includes(Buffer.from(token)), 'Raw JWT leaked into metadata store');
    }
    console.log(JSON.stringify({ test: 'summary', passed: true, realGatewayAndSignedTokens: true, localOnly: true }));
  } finally {
    for (const close of cleanup.reverse()) await close();
    await rm(root, { recursive: true, force: true });
    console.log(JSON.stringify({ test: 'cleanup', temporaryAuthorityAndAppsRemoved: true }));
  }
}
