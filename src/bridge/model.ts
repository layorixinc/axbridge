export interface BridgeDefinition {
  readonly id: string;
  readonly ownerId: string;
  readonly connectorId: string;
  readonly desiredState: 'published' | 'unpublished';
}

export interface BridgeRegistration extends BridgeDefinition {
  /** Monotonic policy revision assigned by the repository, starting at 1. */
  readonly revision: number;
}

export interface BindingAssignment {
  readonly bridgeId: string;
  readonly connectorId: string;
  readonly bridgeRevision: number;
  readonly generation: number;
  /** Host-allocated loopback port, never chosen by a remote request. */
  readonly forwardPort: number;
}

export interface ReadyBinding extends BindingAssignment {
  /** Confirmed frps-owned loopback HTTP endpoint, not the connector's local URL. */
  readonly upstream: string;
}

export function isBridgeId(value: string): boolean {
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(value);
}
/** Names that collide with host routes or well-known paths can never become bridges. */
const RESERVED_BRIDGE_IDS = new Set(['auth', 'owner', 'api', 'b', 'mcp', 'resources', 'connectors', 'bindings', 'setup', 'well-known', 'health', 'static',
  // App hostnames are <bridge>.<suffix>: names that are conventional subdomains of a zone can never become bridges.
  'www', 'connect', 'app', 'apps', 'admin', 'mail', 'smtp', 'imap', 'pop', 'ftp', 'ns', 'ns1', 'ns2', 'cdn', 'login', 'status', 'docs', 'dev', 'test', 'localhost']);
export function isReservedBridgeId(value: string): boolean { return RESERVED_BRIDGE_IDS.has(value); }
/** Forward ports reserved per bridge: active binding, successor, and one retiring generation. */
export const PORTS_PER_BRIDGE = 3;

export function bridgePath(id: string): string {
  if (!isBridgeId(id)) throw new Error('Invalid bridge ID');
  return `/b/${id}/mcp`;
}

/** Lowercase registrable suffix for app hostnames (no scheme, port, path or leading dot). */
export function isAppHostSuffix(value: string): boolean {
  return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(value);
}
export function appHostFor(id: string, suffix: string): string {
  if (!isBridgeId(id) || isReservedBridgeId(id) || !isAppHostSuffix(suffix)) throw new Error('Invalid app host');
  return `${id}.${suffix}`;
}
/** The bridge an incoming Host header names, or null for the suffix itself, reserved names, nested labels, uppercase or other zones. An explicit :port is ignored. */
export function bridgeIdFromAppHost(host: string, suffix: string): string | null {
  const match = /^([a-z0-9-]{1,63})\.([a-z0-9.-]+?)(?::\d{1,5})?$/.exec(host);
  if (!match || match[2] !== suffix || !isBridgeId(match[1]!) || isReservedBridgeId(match[1]!)) return null;
  return match[1]!;
}
