import type { BridgeRepository } from '../bridge/ports';
import type { ConnectorConfig } from '../config/connector';

/** Platform metadata only. Host SQLite is implemented; connector persistence remains a port. */
export interface HostStore {
  readonly bridges: BridgeRepository;
  close(): Promise<void>;
}

export interface ConnectorStore {
  /** Validate persisted input with ConnectorConfigSchema before returning it. */
  read(): Promise<ConnectorConfig | null>;
  /** Persist local approval and a secret reference; never a live signal or plaintext token. */
  save(configuration: ConnectorConfig): Promise<void>;
  close(): Promise<void>;
}
