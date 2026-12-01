import { AsyncEntry } from '@napi-rs/keyring';
import type { SecretStore } from './store';

/** OS user keychain; Linux requires durable Secret Service, never memory-only keyutils. */
export function createNativeSecretStore(namespace = 'axbridge'): SecretStore {
  if (!['win32', 'darwin', 'linux'].includes(process.platform)) throw new Error('No supported native secret store for this platform');
  if (!/^axbridge(?:\.[a-zA-Z0-9-]+)*$/.test(namespace) || namespace.length > 128) throw new TypeError('Invalid axbridge secret namespace');
  const options = process.platform === 'linux' ? { linux: { store: 'secret-service' as const } } : undefined;
  const entry = (reference: string) => {
    if (!reference || reference.length > 256 || reference.includes('\0')) throw new TypeError('Invalid secret reference');
    return new AsyncEntry(namespace, reference, options);
  };
  return {
    async get(reference) { return entry(reference).getPassword(); },
    async set(reference, value) {
      if (!value || value.includes('\0') || Buffer.byteLength(value, 'utf8') > 2560) throw new TypeError('Invalid secret value');
      await entry(reference).setPassword(value);
    },
    async delete(reference) { await entry(reference).deleteCredential(); },
  };
}
