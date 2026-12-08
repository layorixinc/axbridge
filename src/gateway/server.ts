import type { IncomingMessage, ServerResponse } from 'node:http';
import { bridgeIdFromAppHost, bridgePath, isBridgeId } from '../bridge/model';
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
  /** When set, `https://<bridge>.<suffix>/mcp` is the unified bridge address, served beside the public-origin `/b/<bridge>/mcp` form. */
  appHostSuffix?: string,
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
  const remove = (key: string) => {
    const route = routes.get(key);
    if (!route) return;
    routes.delete(key);
    retire(route);
  };
  return {
    close() {
      closed = true;
      for (const id of routes.keys()) remove(id);
      for (const route of [...draining]) retire(route);
    },
    async handle(request, response) {
      const path = (request.url ?? '').split('?')[0];
      const appId = appHostSuffix ? bridgeIdFromAppHost(request.headers.host ?? '', appHostSuffix) : null;
      const match = appId ? (/^\/mcp(?:\/cancel)?$/.test(path) ? [path, appId] : null) : /^\/b\/([^/]+)\/mcp(?:\/cancel)?$/.exec(path);
      const id = match && isBridgeId(match[1]!) ? match[1] : undefined;
      // Routes are keyed per address form: the two forms differ in origin/path checks and resource metadata, so each gets its own proxy.
      const routeKey = appId ? 'app:' + id : id, routeOrigin = appId ? 'https://' + (request.headers.host ?? '').split(':')[0] : publicOrigin, routePath = appId ? '/mcp' : id ? bridgePath(id) : '';
      const reject = (status: number, reason: string) => {
        dependencies.report?.('route_rejected', { status, reason, ...(id ? { bridgeId: id } : {}), method: request.method ?? '' });
        response.writeHead(status, { 'cache-control': 'no-store', connection: 'close' }).end();
      };
      if (closed) { reject(503, 'gateway_closed'); return; }
      if (!id || !routeKey) { reject(404, 'not_a_bridge_path'); return; }
      try {
        const registration = dependencies.bridges.get(id);
        const lease = dependencies.bindings.get(id);
        if (!registration || registration.desiredState !== 'published') {
          remove(routeKey); reject(registration ? 410 : 404, registration ? 'bridge_unpublished' : 'bridge_unknown'); return;
        }
        if (!lease || lease.invalidated.aborted || lease.binding.bridgeId !== id
            || lease.binding.connectorId !== registration.connectorId
            || lease.binding.bridgeRevision !== registration.revision) {
          remove(routeKey); reject(503, !lease ? 'connector_not_bound' : lease.invalidated.aborted ? 'binding_invalidated' : 'binding_stale'); return;
        }
        let route = routes.get(routeKey!);
        if (route && (route.lease.invalidated !== lease.invalidated
            || route.lease.binding.generation !== lease.binding.generation
            || route.lease.binding.bridgeRevision !== lease.binding.bridgeRevision
            || route.lease.binding.forwardPort !== lease.binding.forwardPort
            || route.lease.binding.upstream !== lease.binding.upstream
            || route.lease.upstreamAuthorization !== lease.upstreamAuthorization)) {
          routes.delete(routeKey!); route.lease.invalidated.removeEventListener('abort', route.invalidated);
          const previous = route; route = undefined;
          if (previous.lease.invalidated.aborted) retire(previous);
          else { previous.lease.invalidated.addEventListener('abort', () => retire(previous), { once: true }); drain(previous); }
        }
        if (!route) {
          const target = new URL(lease.binding.upstream);
          if (Number(target.port) !== lease.binding.forwardPort) throw new Error('Binding port does not match assignment');
          const proxy = createBridgeProxy({
            publicOrigin: routeOrigin, publicPath: routePath, upstream: lease.binding.upstream,
            upstreamAuthorization: lease.upstreamAuthorization,
            resourceMetadataUrl: routeOrigin + '/.well-known/oauth-protected-resource' + routePath,
            ...limits, authorize: createBridgeAuthorizer(dependencies, lease, appId ? (request.headers.host ?? '').split(':')[0] : undefined),
            report: (event, fields) => dependencies.report?.(event, { bridgeId: id, generation: lease.binding.generation, ...fields }),
          });
          route = { lease, proxy, invalidated: () => remove(routeKey) };
          routes.set(routeKey!, route);
          lease.invalidated.addEventListener('abort', route.invalidated, { once: true });
          if (lease.invalidated.aborted) { remove(routeKey); reject(503, 'binding_invalidated'); return; }
        }
        await route.proxy.handle(request, response);
      } catch {
        if (!response.headersSent && !response.destroyed) reject(503, 'proxy_error');
        else response.destroy();
      }
    },
  };
}
