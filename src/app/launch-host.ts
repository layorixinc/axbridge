import { join } from 'node:path';
import type { HostLaunchConfig } from '../config/launch';
import type { SecretPacket } from '../cli/input';
import { createVault, openVault } from '../secrets/vault';
import { openHostStore } from '../storage/host-store';
import { openCredentialStore } from '../storage/credential-store';
import { createCredentialAuthority } from '../identity/authority';
import { createEnrollmentService } from '../connector/enrollment-service';
import { createEnrollmentServer } from '../connector/enrollment-server';
import { createPublicationService } from '../bridge/service';
import { createPublicationServer } from '../gateway/management';
import { startNativeHost } from '../tunnel/host';
import { createProcessSupervisor } from '../runtime/supervisor';
import { startHostGateway } from './host';
import { startHostListener } from './listener';
import { closeResources, holdInstanceLock, launchAssets, markInitialized, stateDirectory, status } from './launch-state';
import { openHostIdentity, createHostTokenPolicy, startHostIdentityServer } from './host-identity';
import { createOwnerManagement, type OwnerManagement } from './owner-management';
import { createServer } from 'node:http';
import { bridgeIdFromAppHost } from '../bridge/model';
import { credentialPrincipalId } from '../identity/records';
import { createAppGateway } from '../gateway/app';
import { createAppSessions } from '../gateway/app-sessions';
import { HOSTED_SCOPES } from '../identity/hosted-contracts';

export async function launchHost(config: HostLaunchConfig, secrets: SecretPacket, initialize: boolean, signal: AbortSignal) {
  const resources: Array<() => unknown | Promise<unknown>> = [];
  let listener: Awaited<ReturnType<typeof startHostListener>> | undefined, ready = false;
  let ownerManagement: OwnerManagement | undefined;
  try {
    if (!initialize) { const lock = await holdInstanceLock(config.stateDirectory, 'host'); resources.push(() => lock.release()); }
    const state = await stateDirectory(config, initialize);
    const vault = await (initialize ? createVault : openVault)({ directory: join(state, 'vault'), passphrase: secrets.passphrase }); resources.push(() => vault.close());
    const hosts = openHostStore(join(state, 'host.sqlite'), { forwardPorts: config.forwardPorts, maxBridges: config.maxBridges }); resources.push(() => hosts.close());
    const credentials = openCredentialStore(join(state, 'credentials.sqlite'), { keyIssuer: config.publicOrigin + '/keys' }); resources.push(() => credentials.close());
    const assets = await launchAssets(config);
    const embedded = await openHostIdentity(config, state, vault, initialize, secrets.ownerPassword, credentials.members); resources.push(() => embedded.identity.close());
    const authority = createCredentialAuthority({ store: credentials, trust: embedded.trust, jwksFetch: embedded.jwksFetch, keyIssuer: config.publicOrigin + '/keys',
      allowLoopbackHttp: config.development, ownerBridges: principalId => hosts.bridges.list(principalId).map(bridge => bridge.id) }); resources.push(() => authority.close());
    const policy = await createHostTokenPolicy(embedded.identity, authority, credentials, hosts.bridges);
    // Legacy seed: names from the configuration become owned records once; bridges are managed in the console afterwards.
    for (const id of config.ownerBridgeIds) {
      if (hosts.bridges.get(id) || hosts.bridges.isTombstoned(id)) continue;
      await hosts.bridges.save({ id, ownerId: policy.ownerPrincipal, connectorId: crypto.randomUUID(), desiredState: 'unpublished' }, null);
    }
    if (initialize) {
      await markInitialized(state, 'host'); status('initialized', { role: 'host' }); return;
    }
    const appSessions = createAppSessions({ grantTtlMs: 60_000, sessionTtlMs: 12 * 3_600_000 });
    const appAccess = config.appHostSuffix ? { suffix: config.appHostSuffix, async grant(headers: Headers, appHost: string) {
      const subject = await embedded.identity.sessionSubject(headers);
      if (!subject) return 'anonymous' as const;
      const id = bridgeIdFromAppHost(appHost, config.appHostSuffix!), registration = id ? hosts.bridges.get(id) : undefined;
      if (!id || !registration) return 'forbidden' as const;
      // The owner's account session maps to the owner principal (bridges are keyed by the owner's pinned client identity, not the user id); members are keyed by user subject.
      const owner = await embedded.identity.isOwnerSession(headers);
      const principalId = owner ? policy.ownerPrincipal : credentialPrincipalId({ issuer: embedded.identity.issuer, subject });
      if (!(principalId === registration.ownerId || credentials.members.isMember(id, principalId))) return 'forbidden' as const;
      return { grant: appSessions.grant({ principalId, bridgeId: id, appHost }) };
    } } : undefined;
    const authentication = startHostIdentityServer({ publicOrigin: config.publicOrigin, identity: embedded.identity, policy, ready: () => ready, management: () => ownerManagement, ...(appAccess ? { appAccess } : {}) });
    resources.push(() => authentication.close());
    listener = await startHostListener({ publicOrigin: config.publicOrigin, port: config.listenPort, identity: authentication.url, ...(config.appHostSuffix ? { appHostSuffix: config.appHostSuffix } : {}) });
    resources.push(() => listener!.close());
    signal.throwIfAborted();
    const native = await startNativeHost({ directory: join(state, 'native-owned'), assets, supervisor: createProcessSupervisor(), bridges: hosts.bridges,
      credentials: authority, issuer: embedded.identity.issuer, audience: embedded.connectorResource, controlPort: config.controlPort,
      forwardPorts: config.forwardPorts, portsFor: id => hosts.bridges.ports(id), allowLoopbackHttp: config.development, signal,
      report: (event, fields) => status(event, { role: 'host', ...fields }) }); resources.push(() => native.close());
    const publication = createPublicationService({ bridges: hosts.bridges, operations: hosts.publications, bindings: native.bindings, credentials: authority }); resources.push(() => publication.close());
    const management = createPublicationServer({ service: publication, publicOrigin: config.publicOrigin, allowLoopbackHttp: config.development }); resources.push(() => management.close());
    const enrollmentService = createEnrollmentService({ catalog: credentials, enrollments: credentials.enrollments,
      authority, bridges: hosts.bridges, vault, issuer: embedded.identity.connectors, connectorGrantDays: config.identity.connectorGrantDays });
    const enrollment = createEnrollmentServer({ service: enrollmentService, publicOrigin: config.publicOrigin, allowLoopbackHttp: config.development }); resources.push(() => enrollment.close());
    ownerManagement = createOwnerManagement({ publicOrigin: config.publicOrigin, bridgeIds: () => hosts.bridges.list(policy.ownerPrincipal).map(bridge => bridge.id),
      hostedResource: embedded.hostedResource, publication, enrollment: enrollmentService, issue: policy.management, ...(config.appHostSuffix ? { appHostSuffix: config.appHostSuffix } : {}) });
    const gateway = await startHostGateway({ role: 'host', publicOrigin: config.publicOrigin, listen: { hostname: '127.0.0.1', port: 0 },
      stateDirectory: state, limits: config.limits, ...(config.appHostSuffix ? { appHostSuffix: config.appHostSuffix } : {}) }, { bridges: hosts.bridges, bindings: native.bindings, credentials: authority, members: credentials.members,
      // In-chat app views: a 60 s one-time grant per admitted MCP request, redeemed by the view's iframe on the app host.
      ...(config.appHostSuffix ? { appViews: { grant: input => appSessions.grant(input) } } : {}),
      report: (event, fields) => status(event, { role: 'host', ...fields }) }); resources.push(() => gateway.close());
    let appUrl: string | undefined;
    if (config.appHostSuffix) {
      const appGateway = createAppGateway({ publicOrigin: config.publicOrigin, appHostSuffix: config.appHostSuffix, sessions: appSessions, bridges: hosts.bridges, bindings: native.bindings,
        mcp: { handle: (request, response) => gateway.handle(request, response), resource: embedded.hostedResource, authorizationServer: embedded.identity.issuer, scopes: HOSTED_SCOPES,
          authorizationMetadata: () => embedded.identity.handler(new Request(embedded.identity.issuer + '/.well-known/oauth-authorization-server')) },
        members: credentials.members, limits: config.limits, report: (event, fields) => status(event, { role: 'host', ...fields }) });
      const appServer = createServer((request, response) => { void appGateway.handle(request, response); });
      await new Promise<void>((resolve, reject) => { appServer.once('error', reject); appServer.listen(0, '127.0.0.1', resolve); });
      appUrl = `http://127.0.0.1:${(appServer.address() as { port: number }).port}`;
      resources.push(() => new Promise<void>(resolve => { appGateway.close(); appServer.close(() => resolve()); appServer.closeAllConnections(); }));
    }
    listener.activate({ gateway: `http://127.0.0.1:${gateway.address.port}`, management: management.url, enrollment: enrollment.url, bindings: native.controlUrl, ...(appUrl ? { app: appUrl } : {}) });
    ready = true;
    signal.throwIfAborted();
    status('listening', { role: 'host', origin: config.publicOrigin, connectorPort: config.controlPort, ...(config.appHostSuffix ? { appHostSuffix: config.appHostSuffix } : {}) });
    await Promise.race([
      new Promise<void>(resolve => signal.addEventListener('abort', () => resolve(), { once: true })),
      native.process.exited.then(() => { if (!signal.aborted) throw new Error('Owned host engine exited'); }),
    ]);
  } finally {
    ready = false;
    status('stopping', { role: 'host' });
    try { await listener?.close(); } finally { await closeResources(resources); status('stopped', { role: 'host' }); }
  }
}
