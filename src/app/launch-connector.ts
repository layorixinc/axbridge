import { join } from 'node:path';
import type { ConnectorLaunchConfig } from '../config/launch';
import type { SecretPacket } from '../cli/input';
import type { ConnectorSession } from './connector';
import { createVault, openVault } from '../secrets/vault';
import { createConnectorStore } from '../storage/connector-store';
import { enrollConnector, renewConnector } from '../connector/client';
import { connectNativeConnector, reconnectNativeConnector } from '../connector/runtime';
import { createProcessSupervisor } from '../runtime/supervisor';
import { closeResources, launchAssets, markInitialized, stateDirectory, status } from './launch-state';

async function wait(session: ConnectorSession, milliseconds: number, signal: AbortSignal) {
  if (signal.aborted) return;
  let timer: Timer | undefined;
  const abort = Promise.withResolvers<void>(), stopped = () => abort.resolve();
  signal.addEventListener('abort', stopped, { once: true });
  try {
    await Promise.race([abort.promise, session.closed.then(() => { if (!signal.aborted) throw new Error('Connector disconnected'); }),
      new Promise<void>(resolve => { timer = setTimeout(resolve, milliseconds); })]);
  } finally { clearTimeout(timer); signal.removeEventListener('abort', stopped); }
}
export async function launchConnector(config: ConnectorLaunchConfig, secrets: SecretPacket, initialize: boolean, signal: AbortSignal) {
  const resources: Array<() => unknown | Promise<unknown>> = [];
  let session: ConnectorSession | undefined;
  try {
    const state = await stateDirectory(config, initialize);
    const vault = await (initialize ? createVault : openVault)({ directory: join(state, 'vault'), passphrase: secrets.passphrase }); resources.push(() => vault.close());
    const store = createConnectorStore(vault, 'connector'); resources.push(() => store.close());
    const assets = await launchAssets(config);
    if (initialize) {
      await enrollConnector({ store, hostOrigin: config.hostOrigin, enrollmentToken: secrets.enrollmentToken!, approvedEndpoint: secrets.approvedEndpoint!,
        allowLoopbackHttp: config.development, signal });
      if ((await store.readCredential())?.issuer !== config.issuer) throw new Error('Unexpected enrolled issuer');
      await markInitialized(state, 'connector'); status('registered', { role: 'connector' });
    }
    const saved = await store.read(), credential = await store.readCredential();
    if (!saved || !credential || saved.hostOrigin !== config.hostOrigin || saved.localEndpoint !== config.localEndpoint || credential.issuer !== config.issuer) throw new Error('Persisted connector consent/issuer mismatch');
    // The invitation's token may have aged during local setup. Freshen even the first connection.
    await renewConnector({ store, signal, allowLoopbackHttp: config.development });
    const options = { store, assets, supervisor: createProcessSupervisor(), directory: join(state, 'native-owned'),
      controlOrigin: config.hostOrigin, tunnelOrigin: config.tunnelOrigin, allowLoopbackHttp: config.development, signal };
    status('connecting', { role: 'connector', bridgeId: saved.bridgeId });
    session = await connectNativeConnector(options); resources.push(() => session?.stop(2000));
    for (;;) {
      await session.ready;
      status('ready', { role: 'connector', bridgeId: saved.bridgeId, generation: session.assignment.generation });
      const current = await store.readCredential(); if (!current) throw new Error('Connector credential disappeared');
      await wait(session, Math.max(1000, current.expiresAt - Date.now() - config.renewalLeadMs), signal);
      if (signal.aborted) break;
      status('renewing', { role: 'connector', bridgeId: saved.bridgeId });
      try {
        await renewConnector({ store, signal, allowLoopbackHttp: config.development });
        session = await reconnectNativeConnector(session, options);
      } catch (error) { if (signal.aborted) break; throw error; }
    }
  } finally { status('stopping', { role: 'connector' }); await closeResources(resources); status('stopped', { role: 'connector' }); }
}
