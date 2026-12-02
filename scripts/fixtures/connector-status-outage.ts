// Opt-in acceptance preload only. Never imported by the product entrypoint.
import { readFile, unlink } from 'node:fs/promises';
const trigger = process.env.AXBRIDGE_RECOVERY_TRIGGER;
if (!trigger) throw new Error('Isolated recovery trigger required');
const original = globalThis.fetch;
const fault = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: () => new Response(null, { status: 503 }) });
globalThis.fetch = (async (...args: Parameters<typeof fetch>) => {
  const [input] = args, url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
  if (url.pathname === '/bindings/status') {
    let marker: string | undefined;
    try { marker = await readFile(trigger, 'utf8'); }
    catch (error) { if (!error || typeof error !== 'object' || !('code' in error) || error.code !== 'ENOENT') throw error; }
    if (marker === '503') {
      await unlink(trigger);
      console.log(JSON.stringify({ event: 'recovery_fault', code: 'single_status_503' }));
      return original(fault.url, { signal: AbortSignal.timeout(2000) });
    }
  }
  return original(...args);
}) as typeof fetch;
