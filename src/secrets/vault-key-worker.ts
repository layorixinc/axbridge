import { parentPort, workerData } from 'node:worker_threads';
import { Encrypter, Decrypter } from 'age-encryption';
import * as z from 'zod/v4';

const inputSchema = z.discriminatedUnion('mode', [
  z.object({ mode: z.literal('seal'), passphrase: z.string().max(4096), plaintext: z.string().max(4096) }).strict(),
  z.object({ mode: z.literal('unlock'), passphrase: z.string().max(4096), ciphertext: z.instanceof(Uint8Array).refine(value => value.length <= 16384) }).strict(),
]);
async function run() {
  try {
    const input = inputSchema.parse(workerData);
    if (input.mode === 'seal') {
      const encrypter = new Encrypter(); encrypter.setPassphrase(input.passphrase);
      parentPort!.postMessage({ ok: true, value: await encrypter.encrypt(input.plaintext) });
    } else {
      const decrypter = new Decrypter(); decrypter.addPassphrase(input.passphrase);
      parentPort!.postMessage({ ok: true, value: await decrypter.decrypt(input.ciphertext, 'text') });
    }
  } catch {
    // Do not expose passphrases, identities or decrypted parser contents through worker errors.
    parentPort!.postMessage({ ok: false });
  } finally { parentPort!.close(); }
}
void run();
