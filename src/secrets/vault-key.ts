import { Worker } from 'node:worker_threads';
import * as z from 'zod/v4';

// Injected only by the standalone build from the authoritative worker entry; never configuration or user input.
declare const AXBRIDGE_VAULT_WORKER_SOURCE: string | undefined;

let pending: Promise<unknown> = Promise.resolve();
const replySchema = z.object({ ok: z.boolean(), value: z.union([z.string(), z.instanceof(Uint8Array)]).optional() }).strict();
// Serialize expensive KDF workers process-wide; every worker exits to release its KDF heap.
export function keyOperation<T extends string | Uint8Array>(input: {
  mode: 'seal' | 'unlock'; passphrase: string; plaintext?: string; ciphertext?: Uint8Array;
}): Promise<T> {
  const operation = pending.then(() => new Promise<T>((resolve, reject) => {
    const source = typeof AXBRIDGE_VAULT_WORKER_SOURCE === 'string' ? AXBRIDGE_VAULT_WORKER_SOURCE : undefined;
    const worker = new Worker(source ?? new URL('./vault-key-worker.ts', import.meta.url), { workerData: input, eval: source !== undefined });
    let reply: z.infer<typeof replySchema> | undefined;
    const timer = setTimeout(() => { void worker.terminate(); }, 30_000);
    worker.once('message', value => { const parsed = replySchema.safeParse(value); reply = parsed.success ? parsed.data : { ok: false }; });
    worker.once('error', () => { reply = { ok: false }; });
    worker.once('exit', code => {
      clearTimeout(timer);
      if (code === 0 && reply?.ok && reply.value !== undefined) {
        // The internal request mode determines which validated result type is returned.
        const result = reply.value as T;
        resolve(result);
      }
      else reject(new Error(input.mode === 'unlock' ? 'Vault unlock failed' : 'Vault key encryption failed'));
    });
  }));
  pending = operation.then(() => {}, () => {});
  return operation;
}
