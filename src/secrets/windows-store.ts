import { AsyncEntry } from '@napi-rs/keyring';
import type { SecretStore } from './store';

/** Current Windows user only; no plaintext fallback or credential enumeration. */
export function createWindowsSecretStore(namespace = 'axbridge'): SecretStore {
  if (process.platform !== 'win32') throw new Error('Windows Credential Manager is required');
  if (!/^axbridge(?:\.[a-zA-Z0-9-]+)*$/.test(namespace) || namespace.length > 128) throw new TypeError('Invalid axbridge secret namespace');
  const entry = (reference: string) => {
    if (!reference || reference.length > 256 || reference.includes('\0')) throw new TypeError('Invalid secret reference');
    return new AsyncEntry(namespace, reference);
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
