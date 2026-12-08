import * as z from 'zod/v4';
import { isPublicOrigin } from './endpoints';

export const RouteLimitsSchema = z.object({
  maxConcurrent: z.number().int().positive(),
  maxBodyBytes: z.number().int().positive(),
  maxDurationMs: z.number().int().positive().max(2_147_483_647),
}).strict();

export const HostConfigSchema = z.object({
  role: z.literal('host'),
  publicOrigin: z.string().refine(isPublicOrigin, 'HTTPS origin or explicit loopback development origin required'),
  listen: z.object({ hostname: z.enum(['127.0.0.1', '::1']), port: z.number().int().min(0).max(65535) }).strict(),
  stateDirectory: z.string().min(1),
  limits: RouteLimitsSchema,
  /** Zone of unified bridge addresses (`https://<bridge>.<suffix>/mcp`); absent means public-origin paths only. */
  appHostSuffix: z.string().max(253).optional(),
}).strict();

export type HostConfig = z.infer<typeof HostConfigSchema>;
export type RouteLimits = z.infer<typeof RouteLimitsSchema>;
