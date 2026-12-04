import { join } from 'node:path';
import type { ConnectorLaunchConfig } from '../config/launch';
import type { SecretPacket } from '../cli/input';
import { createVault, openVault } from '../secrets/vault';
import { createConnectorStore } from '../storage/connector-store';
import { enrollConnector, renewConnector } from '../connector/client';
import { connectNativeConnector } from '../connector/runtime';
import { runConnectorRecovery } from '../connector/recovery';
import { createProcessSupervisor } from '../runtime/supervisor';
import { closeResources, holdInstanceLock, launchAssets, markInitialized, stateDirectory, status } from './launch-state';

export async function launchConnector(config: ConnectorLaunchConfig, secrets: SecretPacket, initialize: boolean, signal: AbortSignal) {
  const resources: Array<() => unknown | Promise<unknown>> = [];
  try {
    if (!initialize) { const lock = await holdInstanceLock(config.stateDirectory, 'connector'); resources.push(() => lock.release()); }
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
    const options = { store, assets, supervisor: createProcessSupervisor(), directory: join(state, 'native-owned'),
      controlOrigin: config.hostOrigin, tunnelOrigin: config.tunnelOrigin, allowLoopbackHttp: config.development, signal };
    status('connecting', { role: 'connector', bridgeId: saved.bridgeId });
    await runConnectorRecovery({ signal, renewalLeadMs: config.renewalLeadMs,
      renew: () => renewConnector({ store, signal, allowLoopbackHttp: config.development }),
      connect: () => connectNativeConnector(options),
      report: (event, fields) => status(event, { role: 'connector', ...fields }),
    });
  } finally { status('stopping', { role: 'connector' }); await closeResources(resources); status('stopped', { role: 'connector' }); }
}
