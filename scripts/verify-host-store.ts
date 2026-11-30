import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Subprocess } from 'bun';
import type { BridgeDefinition, BridgeRegistration } from '../src/bridge/model';
import type { BridgeSaveResult } from '../src/bridge/ports';
import { openHostStore } from '../src/storage/host-store';

const definition: BridgeDefinition = { id: 'live-probe', ownerId: 'probe-owner', connectorId: 'probe-connector', desiredState: 'published' };
interface ResultFrame { event: 'result'; record?: BridgeRegistration | null; result?: BridgeSaveResult }
function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }

if (process.argv[2] === '--worker') {
  const file = process.argv[3], mode = process.argv[4];
  const store = openHostStore(file);
  try {
    if (mode === 'seed') console.log(JSON.stringify({ event: 'result', result: await store.bridges.save(definition, null) }));
    else if (mode === 'read') console.log(JSON.stringify({ event: 'result', record: store.bridges.get(definition.id) }));
    else if (mode === 'race') {
      const current = store.bridges.get(definition.id);
      assert(current, 'worker cannot find the persisted registration');
      const desiredState = process.argv[5];
      assert(desiredState === 'published' || desiredState === 'unpublished', 'invalid test intent');
      console.log(JSON.stringify({ event: 'ready', revision: current.revision }));
      assert(await Bun.stdin.text() === 'go\n', 'missing coordinator barrier');
      const result = await store.bridges.save({ ...definition, desiredState }, current.revision);
      console.log(JSON.stringify({ event: 'result', result }));
    } else throw new Error('invalid internal verification worker mode');
  } finally { await store.close(); }
} else {
  // All data is synthetic. No application/database path is accepted by the coordinator.
  const directory = await mkdtemp(join(tmpdir(), 'axbridge-store-live-'));
  const file = join(directory, 'host.sqlite');
  const children: Subprocess<'pipe', 'pipe', 'pipe'>[] = [];
  const start = (mode: string, intent?: string) => {
    const child = Bun.spawn([process.execPath, import.meta.path, '--worker', file, mode, ...(intent ? [intent] : [])], {
      stdin: 'pipe', stdout: 'pipe', stderr: 'pipe',
    });
    children.push(child);
    const deadline = setTimeout(() => child.kill(), 15_000);
    void child.exited.then(() => clearTimeout(deadline));
    return child;
  };
  const readText = async (stream: ReadableStream<Uint8Array>): Promise<string> => {
    const decoder = new TextDecoder();
    let text = '';
    for await (const chunk of stream) text += decoder.decode(chunk, { stream: true });
    return text + decoder.decode();
  };
  const result = async (child: Subprocess<'pipe', 'pipe', 'pipe'>): Promise<ResultFrame> => {
    const [text, errors, code] = await Promise.all([readText(child.stdout), readText(child.stderr), child.exited]);
    if (code !== 0) throw new Error(`Verification worker failed (${code}): ${errors}`);
    const frame = JSON.parse(text.trim()) as ResultFrame;
    assert(frame.event === 'result', 'invalid worker result frame');
    return frame;
  };
  const ready = async (child: Subprocess<'pipe', 'pipe', 'pipe'>): Promise<number> => {
    const reader = child.stdout.getReader(), decoder = new TextDecoder();
    let buffer = '';
    try {
      while (!buffer.includes('\n')) {
        const part = await reader.read();
        assert(!part.done, 'worker exited before the barrier');
        buffer += decoder.decode(part.value, { stream: true });
      }
      const frame = JSON.parse(buffer.trim()) as { event: string; revision: number };
      assert(frame.event === 'ready' && Number.isSafeInteger(frame.revision), 'invalid worker readiness frame');
      return frame.revision;
    } finally { reader.releaseLock(); }
  };
  try {
    const created = (await result(start('seed'))).result;
    assert(created?.saved && created.registration.revision === 1, 'seed process did not commit revision 1');
    const reopened = (await result(start('read'))).record;
    assert(reopened?.revision === 1 && reopened.ownerId === definition.ownerId, 'restart lost initial registration');
    console.log(JSON.stringify({ test: 'process-exit-and-reopen', passed: true, revision: reopened.revision }));
    const first = start('race', 'published'), second = start('race', 'unpublished');
    const revisions = await Promise.all([ready(first), ready(second)]);
    assert(revisions.every(revision => revision === 1), 'workers did not read the same base revision');
    first.stdin.write('go\n'); first.stdin.end();
    second.stdin.write('go\n'); second.stdin.end();
    const results = (await Promise.all([result(first), result(second)])).map(frame => frame.result);
    const winner = results.find(value => value?.saved);
    const loser = results.find(value => value && !value.saved);
    assert(winner?.saved && loser && !loser.saved, 'CAS did not produce one success and one conflict');
    assert(winner.registration.revision === 2 && loser.current?.revision === 2, 'CAS returned inconsistent committed revisions');
    const final = (await result(start('read'))).record;
    assert(final?.revision === 2 && final.desiredState === winner.registration.desiredState, 'restart lost the winning update');
    console.log(JSON.stringify({ test: 'simultaneous-cross-process-cas', passed: true, workerPids: [first.pid, second.pid], baseRevisions: revisions, successfulWrites: 1, conflicts: 1, persisted: final }));
  } finally {
    for (const child of children) if (child.exitCode === null && child.signalCode === null) child.kill();
    await Promise.all(children.map(child => child.exited));
    await rm(directory, { recursive: true, force: true });
    console.log(JSON.stringify({ test: 'cleanup', temporaryDatabaseRemoved: true }));
  }
}
