import { join } from 'node:path';
import type { HostLaunchConfig } from '../config/launch';
import type { SecretPacket } from '../cli/input';
import { createVault, openVault } from '../secrets/vault';
import { openHostStore } from '../storage/host-store';
import { openCredentialStore } from '../storage/credential-store';
import { createCredentialAuthority } from '../identity/authority';
import { createOidcConnectorIssuer } from '../connector/issuer';
import { createEnrollmentService } from '../connector/enrollment-service';
import { createEnrollmentServer } from '../connector/enrollment-server';
import { createPublicationService } from '../bridge/service';
import { createPublicationServer } from '../gateway/management';
import { startNativeHost } from '../tunnel/host';
import { createProcessSupervisor } from '../runtime/supervisor';
import { startHostGateway } from './host';
import { startHostListener } from './listener';
import { closeResources, launchAssets, markInitialized, stateDirectory, status } from './launch-state';

export async function launchHost(config: HostLaunchConfig, secrets: SecretPacket, initialize: boolean, signal: AbortSignal) {
  const resources: Array<() => unknown | Promise<unknown>> = [];
  try {
    const state = await stateDirectory(config, initialize);
    const vault = await (initialize ? createVault : openVault)({ directory: join(state, 'vault'), passphrase: secrets.passphrase }); resources.push(() => vault.close());
    const hosts = openHostStore(join(state, 'host.sqlite')); resources.push(() => hosts.close());
    const credentials = openCredentialStore(join(state, 'credentials.sqlite')); resources.push(() => credentials.close());
    const authority = createCredentialAuthority({ store: credentials, trust: config.trust, allowLoopbackHttp: config.development }); resources.push(() => authority.close());
    const assets = await launchAssets(config);
    if (initialize) {
      const evidence = await authority.inspectIssuerToken('agent', secrets.ownerToken!);
      if (!evidence || !['bridge:manage', 'bridge:access'].every(scope => evidence.scope.split(/\s+/).includes(scope))) throw new Error('Reviewed owner token scope/signature required');
      credentials.register({ credentialId: crypto.randomUUID(), issuer: evidence.iss, subject: evidence.sub, tokenId: evidence.jti,
        owner: { issuer: evidence.iss, subject: evidence.sub }, use: 'agent', audience: evidence.aud,
        capabilities: ['bridge:manage', 'bridge:access'], bridgeIds: config.ownerBridgeIds, expiresAt: evidence.exp * 1000 });
      await vault.set(config.connectorIssuer.initialAccessTokenRef, secrets.issuerRegistrationToken!);
      await createOidcConnectorIssuer({ ...config.connectorIssuer, vault, allowLoopbackHttp: config.development });
      await markInitialized(state, 'host'); status('initialized', { role: 'host' }); return;
    }
    const issuer = await createOidcConnectorIssuer({ ...config.connectorIssuer, vault, allowLoopbackHttp: config.development });
    const native = await startNativeHost({ directory: join(state, 'native-owned'), assets, supervisor: createProcessSupervisor(), bridges: hosts.bridges,
      credentials: authority, issuer: config.connectorIssuer.issuer, audience: config.connectorIssuer.resource, controlPort: config.controlPort,
      forwardPorts: config.forwardPorts, allowLoopbackHttp: config.development, signal }); resources.push(() => native.close());
    const publication = createPublicationService({ bridges: hosts.bridges, operations: hosts.publications, bindings: native.bindings, credentials: authority }); resources.push(() => publication.close());
    const management = createPublicationServer({ service: publication, publicOrigin: config.publicOrigin, allowLoopbackHttp: config.development }); resources.push(() => management.close());
    const enrollment = createEnrollmentServer({ service: createEnrollmentService({ catalog: credentials, enrollments: credentials.enrollments,
      authority, bridges: hosts.bridges, vault, issuer }), publicOrigin: config.publicOrigin, allowLoopbackHttp: config.development }); resources.push(() => enrollment.close());
    const gateway = await startHostGateway({ role: 'host', publicOrigin: config.publicOrigin, listen: { hostname: '127.0.0.1', port: 0 },
      stateDirectory: state, limits: config.limits }, { bridges: hosts.bridges, bindings: native.bindings, credentials: authority }); resources.push(() => gateway.close());
    const listener = await startHostListener({ publicOrigin: config.publicOrigin, port: config.listenPort,
      gateway: `http://127.0.0.1:${gateway.address.port}`, management: management.url, enrollment: enrollment.url, bindings: native.controlUrl }); resources.push(() => listener.close());
    signal.throwIfAborted();
    status('listening', { role: 'host', origin: config.publicOrigin, connectorPort: config.controlPort });
    await Promise.race([
      new Promise<void>(resolve => signal.addEventListener('abort', () => resolve(), { once: true })),
      native.process.exited.then(() => { if (!signal.aborted) throw new Error('Owned host engine exited'); }),
    ]);
  } finally { status('stopping', { role: 'host' }); await closeResources(resources); status('stopped', { role: 'host' }); }
}
