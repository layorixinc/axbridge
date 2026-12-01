import { expect, test } from 'bun:test';
import { createNativeSecretStore } from '../src/secrets/native-store';

const native = test.skipIf(process.env.AXBRIDGE_TEST_NATIVE_SECRETS !== '1');
native('native secrets persist across handles, isolate namespaces, replace and delete', async () => {
  const namespace = `axbridge.test.${crypto.randomUUID()}`;
  const first = createNativeSecretStore(namespace), second = createNativeSecretStore(namespace);
  const isolated = createNativeSecretStore(`${namespace}.other`), reference = crypto.randomUUID();
  const original = `한글-${crypto.randomUUID()}`, replacement = crypto.randomUUID();
  try {
    expect(await first.get(reference)).toBeNull();
    await first.set(reference, original);
    expect(await second.get(reference)).toBe(original);
    expect(await isolated.get(reference)).toBeNull();
    await second.set(reference, replacement);
    expect(await first.get(reference)).toBe(replacement);
    await first.delete(reference);
    expect(await second.get(reference)).toBeNull();
    await first.delete(reference);
  } finally { await first.delete(reference); }
});

native('invalid references and values cannot overwrite a native credential', async () => {
  const store = createNativeSecretStore(`axbridge.test.${crypto.randomUUID()}`), reference = crypto.randomUUID();
  const original = crypto.randomUUID();
  try {
    await store.set(reference, original);
    for (const bad of ['', 'a\0b', 'x'.repeat(257)]) {
      await expect(store.get(bad)).rejects.toBeInstanceOf(TypeError);
      await expect(store.set(bad, 'synthetic')).rejects.toBeInstanceOf(TypeError);
      await expect(store.delete(bad)).rejects.toBeInstanceOf(TypeError);
    }
    for (const bad of ['', 'a\0b', 'x'.repeat(2561), '密'.repeat(854)]) await expect(store.set(reference, bad)).rejects.toBeInstanceOf(TypeError);
    expect(await store.get(reference)).toBe(original);
    expect(() => createNativeSecretStore('unrelated-service')).toThrow(TypeError);
  } finally { await store.delete(reference); }
});

test('portable validation rejects invalid identifiers and values without a desktop keychain', async () => {
  for (const namespace of ['', 'unrelated-service', 'axbridge.a\0b', `axbridge.${'x'.repeat(129)}`]) {
    expect(() => createNativeSecretStore(namespace)).toThrow(TypeError);
  }
  const store = createNativeSecretStore(`axbridge.test.${crypto.randomUUID()}`);
  for (const reference of ['', 'a\0b', 'x'.repeat(257)]) {
    await expect(store.get(reference)).rejects.toBeInstanceOf(TypeError);
    await expect(store.set(reference, 'synthetic')).rejects.toBeInstanceOf(TypeError);
    await expect(store.delete(reference)).rejects.toBeInstanceOf(TypeError);
  }
  for (const value of ['', 'a\0b', 'x'.repeat(2561), '密'.repeat(854)]) {
    await expect(store.set('synthetic', value)).rejects.toBeInstanceOf(TypeError);
  }
});
