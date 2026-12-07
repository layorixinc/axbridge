import type { Publication, DiscoveredTool } from '../mcp/publication';
import type { CallToolResult } from '@modelcontextprotocol/client';
export class SetupError extends Error {
  constructor(readonly status: number, readonly code: string) { super(code); this.name = 'SetupError'; }
}
export interface SetupProfile {
  id: string;
  displayName: string;
  hostOrigin?: string;
  tunnelOrigin?: string;
  endpoint?: string;
  /** Approved loopback origin of the app's own web UI, when the operator chose to expose it through the bridge's app hostname. */
  appOrigin?: string;
  revision: number | null;
  /** Unlocked profiles only: false when enrollment never produced a host credential (remove and recreate with a fresh token). */
  enrolled?: boolean;
  publication?: Publication;
  status: 'locked' | 'stopped' | 'connecting' | 'registered' | 'ready' | 'reconnecting' | 'renewing' | 'failed';
  code?: string;
  /** Bounded diagnostics from the connector: which control phase failed and the host's HTTP status; never payloads or secrets. */
  phase?: string;
  httpStatus?: number;
  reason?: string;
  bridgeId?: string;
  generation?: number;
}
export interface SetupBackend {
  list(): Promise<SetupProfile[]>;
  discover(input: { endpoint: string; bearerToken?: string; consent: boolean; profileId?: string }, signal: AbortSignal): Promise<DiscoveredTool[]>;
  /** Import a local server's tool manifest as an all-disabled HTTP publication. */
  manifest(input: { url: string; consent: boolean }, signal: AbortSignal): Promise<Publication>;
  create(input: { displayName: string; hostOrigin: string; tunnelOrigin: string; publication: Publication; passphrase: string;
    confirmPassphrase: string; enrollmentToken: string; upstreamBearerToken?: string; consent: boolean; appOrigin?: string; appConsent?: boolean }, signal: AbortSignal): Promise<SetupProfile>;
  unlock(input: { id: string; passphrase: string }, signal: AbortSignal): Promise<SetupProfile>;
  update(input: { id: string; expectedRevision: number; publication: Publication; upstreamBearerToken?: string;
    replaceUpstreamSecret: boolean; consent: boolean }, signal: AbortSignal): Promise<SetupProfile>;
  start(input: { id: string }, signal: AbortSignal): Promise<SetupProfile>;
  stop(input: { id: string }, signal: AbortSignal): Promise<SetupProfile>;
  lock(input: { id: string }, signal: AbortSignal): Promise<SetupProfile>;
  remove(input: { id: string; confirm: boolean }, signal: AbortSignal): Promise<void>;
  test(input: { publication: Publication; name: string; args: Record<string, unknown>; confirmWrite: boolean;
    bearerToken?: string; consent: boolean; profileId?: string }, signal: AbortSignal): Promise<CallToolResult>;
}
