import type { BridgeRepository } from '../bridge/ports';
import type { ConnectorConfig } from '../config/connector';
import type { ConnectorCredential } from '../wire/contracts';
import type { PublicationRepository } from '../bridge/publications';

/** Host metadata is SQLite; connector configuration/credentials share one encrypted vault entry. */
export interface HostStore {
  readonly bridges: BridgeRepository;
  readonly publications: PublicationRepository;
  close(): Promise<void>;
}

export interface ConnectorStore {
  readonly credentialRef: string;
  read(): Promise<ConnectorConfig | null>;
  readCredential(): Promise<ConnectorCredential | null>;
  /** Configuration and secret are one encrypted atomic entry; initial save never overwrites. */
  saveEnrollment(configuration: ConnectorConfig, credential: ConnectorCredential): Promise<void>;
  replaceCredential(expectedId: string, credential: ConnectorCredential): Promise<void>;
  /** Releases the adapter, not the caller-owned vault. */
  close(): Promise<void>;
}
