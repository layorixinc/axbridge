import { expect, test } from 'bun:test';
import { createBindings } from '../src/tunnel/bindings';
import type { BridgeRegistration } from '../src/bridge/model';
import type { CredentialLease } from '../src/identity/credentials';

const registration: BridgeRegistration = { id: 'alpha', ownerId: 'owner', connectorId: 'connector', desiredState: 'published', revision: 1 };
function fixture() {
  const revoked = new AbortController();
  const credential: CredentialLease = { credentialId: 'a', principal: { id: 'owner' }, use: 'connector', capabilities: ['connector:connect'], bridgeIds: ['alpha'], expiresAt: Date.now() + 60_000, revoked: revoked.signal };
  let current = registration, online = false, probe = false, closed = true, generation = 0;
  const bindings = createBindings({ bridges: { get: () => current }, ports: [45678], nextGeneration: () => ++generation,
    nativeOnline: async () => online, portClosed: async () => closed, probe: async () => probe, withdrawalTimeoutMs: 30 });
  return { bindings, credential, revoked, setPolicy: (value: BridgeRegistration) => { current = value; }, setNative: (a: boolean, b: boolean, c: boolean) => { online = a; probe = b; closed = c; } };
}
test('admission and an open port are not readiness; native status and private probe are both required', async () => {
  const f = fixture(); const assignment = await f.bindings.provision(registration, f.credential);
  expect(f.bindings.get('alpha')).toBeNull();
  f.setNative(true, false, false); expect(await f.bindings.confirm(assignment)).toBe(false);
  f.setNative(true, true, false); expect(await f.bindings.confirm(assignment)).toBe(true);
  const lease = f.bindings.get('alpha')!;
  f.revoked.abort(); expect(lease.invalidated.aborted).toBe(true); expect(f.bindings.get('alpha')).toBeNull();
});
test('withdrawal quarantines live ports and stale generation cannot withdraw a replacement', async () => {
  const f = fixture(), first = await f.bindings.provision(registration, f.credential);
  f.setNative(true, true, false); await f.bindings.confirm(first);
  const lease = f.bindings.get('alpha')!;
  await expect(f.bindings.withdraw(first)).rejects.toThrow(); expect(lease.invalidated.aborted).toBe(true);
  await expect(f.bindings.provision(registration, f.credential)).rejects.toThrow();
  f.setNative(false, false, true); await f.bindings.withdraw(first);
  const second = await f.bindings.provision(registration, f.credential);
  expect(second.generation).toBeGreaterThan(first.generation);
  await expect(f.bindings.withdraw(first)).rejects.toThrow();
  expect(f.bindings.reservations.get('alpha')?.assignment).toEqual(second);
  await f.bindings.withdraw(second);
});
test('policy changes during a probe cannot promote stale readiness', async () => {
  const f = fixture(), assignment = await f.bindings.provision(registration, f.credential);
  f.setNative(true, true, false); f.setPolicy({ ...registration, revision: 2 });
  expect(await f.bindings.confirm(assignment)).toBe(false); expect(f.bindings.get('alpha')).toBeNull();
});
