import type { IncomingMessage, ServerResponse } from 'node:http';
import { bridgePath, isBridgeId } from '../bridge/model';
import type { BindingLease } from '../bridge/ports';
import type { RouteLimits } from '../config/host';
import { createBridgeProxy, type BridgeProxy } from '../transport/bridge-proxy';
import { createBridgeAuthorizer, type GatewayDependencies } from './policy';

export interface Gateway {
  handle(request: IncomingMessage, response: ServerResponse): Promise<void>;
  /** Stop admission and all owned exchanges. Closing this instance is irreversible. */
  close(): void;
}

interface Route {
  readonly lease: BindingLease;
  readonly proxy: BridgeProxy;
  readonly invalidated: () => void;
}

/** Public MCP facade only; no fake console, enrollment or engine administration routes. */
export function createGateway(
  publicOrigin: string,
  limits: RouteLimits,
  dependencies: GatewayDependencies,
): Gateway {
  const routes = new Map<string, Route>(), draining = new Set<Route>();
  let closed = false;
  const retire = (route: Route) => {
    draining.delete(route);
    route.lease.invalidated.removeEventListener('abort', route.invalidated);
    route.proxy.unpublish();
  };
  /** A replaced route keeps its in-flight exchanges until they end, its lease is invalidated or the gateway closes. */
  const drain = (route: Route) => {
    draining.add(route);
    if (route.lease.invalidated.aborted || route.proxy.activeRequests === 0) { retire(route); return; }
    const timer = setInterval(() => { if (route.proxy.activeRequests === 0 || !draining.has(route)) { clearInterval(timer); if (draining.has(route)) retire(route); } }, 250);
    timer.unref();
  };
  const remove = (id: string) => {
    const route = routes.get(id);
    if (!route) return;
    routes.delete(id);
    retire(route);
  };
  return {
    close() {
      closed = true;
      for (const id of routes.keys()) remove(id);
      for (const route of [...draining]) retire(route);
    },
    async handle(request, response) {
      const reject = (status: number) => {
        response.writeHead(status, { 'cache-control': 'no-store', connection: 'close' }).end();
      };
      if (closed) { reject(503); return; }
      const path = (request.url ?? '').split('?')[0];
      const match = /^\/b\/([^/]+)\/mcp(?:\/cancel)?$/.exec(path);
      if (!match || !isBridgeId(match[1])) { reject(404); return; }
      const id = match[1];
      try {
        const registration = dependencies.bridges.get(id);
        const lease = dependencies.bindings.get(id);
        if (!registration || registration.desiredState !== 'published') {
          remove(id); reject(registration ? 410 : 404); return;
        }
        if (!lease || lease.invalidated.aborted || lease.binding.bridgeId !== id
            || lease.binding.connectorId !== registration.connectorId
            || lease.binding.bridgeRevision !== registration.revision) {
          remove(id); reject(503); return;
        }
        let route = routes.get(id);
        if (route && (route.lease.invalidated !== lease.invalidated
            || route.lease.binding.generation !== lease.binding.generation
            || route.lease.binding.bridgeRevision !== lease.binding.bridgeRevision
            || route.lease.binding.forwardPort !== lease.binding.forwardPort
            || route.lease.binding.upstream !== lease.binding.upstream
            || route.lease.upstreamAuthorization !== lease.upstreamAuthorization)) {
          routes.delete(id); route.lease.invalidated.removeEventListener('abort', route.invalidated);
          const previous = route; route = undefined;
          if (previous.lease.invalidated.aborted) retire(previous);
          else { previous.lease.invalidated.addEventListener('abort', () => retire(previous), { once: true }); drain(previous); }
        }
        if (!route) {
          const target = new URL(lease.binding.upstream);
          if (Number(target.port) !== lease.binding.forwardPort) throw new Error('Binding port does not match assignment');
          const proxy = createBridgeProxy({
            publicOrigin, publicPath: bridgePath(id), upstream: lease.binding.upstream,
            upstreamAuthorization: lease.upstreamAuthorization,
            resourceMetadataUrl: publicOrigin + '/.well-known/oauth-protected-resource' + bridgePath(id),
            ...limits, authorize: createBridgeAuthorizer(dependencies, lease),
          });
          route = { lease, proxy, invalidated: () => remove(id) };
          routes.set(id, route);
          lease.invalidated.addEventListener('abort', route.invalidated, { once: true });
          if (lease.invalidated.aborted) { remove(id); reject(503); return; }
        }
        await route.proxy.handle(request, response);
      } catch {
        if (!response.headersSent && !response.destroyed) reject(503);
        else response.destroy();
      }
    },
  };
}
