import * as z from 'zod/v4';
import { isAbsolute, dirname, resolve } from 'node:path';
import { isLocalEndpoint } from './endpoints';
import { bridgeIdFromAppHost, isAppHostSuffix, isBridgeId } from '../bridge/model';
import { RouteLimitsSchema } from './host';
import { privateDirectory, privatePaths, readPrivate } from '../secrets/vault-files';

const absolute = z.string().min(1).max(4096).refine(value => isAbsolute(value) && !value.includes('\0'));
const endpoint = z.string().max(2048).url();
const asset = z.object({ path: absolute, sha256: z.string().regex(/^[a-f0-9]{64}$/), noticesPath: absolute }).strict();
/** `asset`: optional protected override of the consent-installed pinned engine (offline or custom builds). */
const base = { stateDirectory: absolute, asset: asset.optional(), development: z.boolean().default(false) };
const host = z.object({ ...base, role: z.literal('host'), publicOrigin: endpoint,
  listenPort: z.number().int().min(1024).max(65535), controlPort: z.number().int().min(1024).max(65535),
  /** Pool of loopback ports; each bridge reserves three from it at creation. */
  forwardPorts: z.array(z.number().int().min(1024).max(65535)).min(3).max(1024), limits: RouteLimitsSchema,
  /** Legacy seed: names listed here are created as owner bridges on start if absent (idempotent). Bridges are managed in the owner console. */
  ownerBridgeIds: z.array(z.string().refine(isBridgeId)).max(128).default([]),
  maxBridges: z.number().int().min(1).max(1024).default(32),
  /** Zone whose <bridge>.<suffix> hostnames serve each published app's own web UI (routed to listenPort); absent means MCP only. */
  appHostSuffix: z.string().max(253).refine(isAppHostSuffix).optional(),
  identity: z.object({ ownerEmail: z.email().max(254).toLowerCase(), connectorTtlSeconds: z.number().int().min(15).max(600).default(120),
    agentTtlSeconds: z.number().int().min(15).max(600).default(600),
    /** Connector grant length in days for new enrollments and owner extensions; 0 means no end. */
    connectorGrantDays: z.number().int().min(0).max(3650).default(90) }).strict(),
}).strict();
/** Host shape and host-only consistency rules without the source/standalone asset rule (used when generating a configuration). */
export const HostLaunchConfigSchema = host.superRefine((value, ctx) => {
  if (!safeUrl(value.publicOrigin, value.development, true)) ctx.addIssue({ code: 'custom', message: 'Explicit HTTPS public origin required' });
  if (new Set([value.listenPort, value.controlPort, ...value.forwardPorts]).size !== value.forwardPorts.length + 2
      || new Set(value.ownerBridgeIds).size !== value.ownerBridgeIds.length) ctx.addIssue({ code: 'custom', message: 'Host ports and owner scope must be unique' });
  if (value.appHostSuffix && safeUrl(value.publicOrigin, value.development, true) && bridgeIdFromAppHost(new URL(value.publicOrigin).host, value.appHostSuffix)) ctx.addIssue({ code: 'custom', message: 'The public origin must not be an app hostname' });
});
const connector = z.object({ ...base, role: z.literal('connector'), hostOrigin: endpoint, tunnelOrigin: endpoint, issuer: endpoint,
  localEndpoint: z.string().max(4096).refine(isLocalEndpoint), renewalLeadMs: z.number().int().min(1000).max(60_000).default(30_000),
}).strict();
function safeUrl(value: string, development: boolean, originOnly = false) {
  try {
    const url = new URL(value);
    return !url.username && !url.password && !url.search && !url.hash && (!originOnly || url.origin === value)
      && (url.protocol === 'https:' || (development && url.protocol === 'http:' && url.hostname === '127.0.0.1'));
  } catch { return false; }
}
export const LaunchConfigSchema = z.discriminatedUnion('role', [host, connector]).superRefine((value, ctx) => {
  const urls = value.role === 'connector' ? [value.issuer] : [];
  const origins = value.role === 'host' ? [value.publicOrigin] : [value.hostOrigin, value.tunnelOrigin];
  if (urls.some(url => !safeUrl(url, value.development)) || origins.some(url => !safeUrl(url, value.development, true))) ctx.addIssue({ code: 'custom', message: 'Explicit HTTPS trust or literal-loopback development required' });
  if (value.role === 'host' && (new Set([value.listenPort, value.controlPort, ...value.forwardPorts]).size !== value.forwardPorts.length + 2
      || new Set(value.ownerBridgeIds).size !== value.ownerBridgeIds.length)) ctx.addIssue({ code: 'custom', message: 'Host ports and owner scope must be unique' });
  if (value.role === 'host' && safeUrl(value.publicOrigin, value.development, true) && value.publicOrigin.startsWith('http:') && Number(new URL(value.publicOrigin).port) !== value.listenPort) ctx.addIssue({ code: 'custom', message: 'Development origin port must match listener' });
});
export type LaunchConfig = z.infer<typeof LaunchConfigSchema>;
export type HostLaunchConfig = Extract<LaunchConfig, { role: 'host' }>;
export type ConnectorLaunchConfig = Extract<LaunchConfig, { role: 'connector' }>;
export async function readLaunchConfig(path: string): Promise<LaunchConfig> {
  const file = resolve(path); await privateDirectory(dirname(file), false);
  await privatePaths([file]);
  const bytes = await readPrivate(file, 65536);
  try { return LaunchConfigSchema.parse(JSON.parse(new TextDecoder().decode(bytes))); }
  catch { throw new Error('Invalid launcher configuration'); }
}
