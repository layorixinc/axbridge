import * as z from 'zod/v4';
import { isBridgeId } from '../bridge/model';
import { isLocalEndpoint, isPublicOrigin } from './endpoints';

/** Persist only after local endpoint consent and successful enrollment. */
export const ConnectorConfigSchema = z.object({
  role: z.literal('connector'),
  hostOrigin: z.string().refine(isPublicOrigin),
  bridgeId: z.string().refine(isBridgeId),
  connectorId: z.string().min(1).max(128),
  localEndpoint: z.string().refine(isLocalEndpoint, 'Explicit loopback endpoint with port required'),
  credentialRef: z.string().min(1).max(256),
}).strict();

export type ConnectorConfig = z.infer<typeof ConnectorConfigSchema>;
