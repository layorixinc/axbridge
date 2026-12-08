import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { HostConfigSchema } from '../config/host';
import { createGateway } from '../gateway/server';
import type { GatewayDependencies } from '../gateway/policy';

export interface HostGateway {
  /** Local listener only; does not claim public ingress or native engines are ready. */
  readonly address: { readonly hostname: string; readonly port: number };
  /** Same handler the listener serves; the app gateway delegates unified-address MCP requests to it. */
  handle(request: IncomingMessage, response: ServerResponse): Promise<void>;
  close(): Promise<void>;
}

/** Concrete HTTP composition. Providers remain required injected capabilities, not defaults. */
export async function startHostGateway(configuration: unknown, dependencies: GatewayDependencies): Promise<HostGateway> {
  const config = HostConfigSchema.parse(configuration);
  const gateway = createGateway(config.publicOrigin, config.limits, dependencies, config.appHostSuffix);
  const server = createServer((request, response) => { void gateway.handle(request, response); });
  const listening = Promise.withResolvers<void>();
  server.once('error', listening.reject);
  server.listen(config.listen.port, config.listen.hostname, listening.resolve);
  try { await listening.promise; }
  catch (error) { gateway.close(); throw error; }
  const address = server.address();
  if (!address || typeof address === 'string') {
    gateway.close(); server.close(); throw new Error('Gateway has no TCP address');
  }
  let closing: Promise<void> | undefined;
  return {
    address: { hostname: address.address, port: address.port },
    handle: (request, response) => gateway.handle(request, response),
    close() {
      if (!closing) {
        gateway.close();
        const stopped = Promise.withResolvers<void>();
        server.close(error => error ? stopped.reject(error) : stopped.resolve());
        server.closeAllConnections();
        closing = stopped.promise;
      }
      return closing;
    },
  };
}
