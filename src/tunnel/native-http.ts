import { createConnection, createServer } from 'node:net';
import { createHmac } from 'node:crypto';

export async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const port = (server.address() as { port: number }).port;
  await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  return port;
}
export async function portClosed(port: number): Promise<boolean> {
  return new Promise(resolve => {
    const socket = createConnection({ host: '127.0.0.1', port });
    socket.setTimeout(500);
    const finish = (closed: boolean) => { socket.destroy(); resolve(closed); };
    socket.once('connect', () => finish(false)); socket.once('timeout', () => finish(false));
    socket.once('error', (error: NodeJS.ErrnoException) => finish(error.code === 'ECONNREFUSED'));
  });
}
export async function until(check: () => Promise<boolean>, signal: AbortSignal, timeoutMs = 10_000) {
  const end = Date.now() + timeoutMs;
  do { signal.throwIfAborted(); if (await check()) return; await Bun.sleep(50); } while (Date.now() < end);
  throw new Error('Native lifecycle deadline exceeded');
}
export function probeProof(secret: string, nonce: string) { return createHmac('sha256', secret).update(nonce).digest('hex'); }
export async function boundedJson(response: Response): Promise<unknown> {
  if (!response.ok) { await response.body?.cancel(); throw new Error('Native control request rejected'); }
  if (!response.body) throw new Error('Missing control response');
  const reader = response.body.getReader(); const parts: Uint8Array[] = []; let length = 0;
  try {
    for (;;) { const { value, done } = await reader.read(); if (done) break; length += value.length; if (length > 65536) throw new Error('Control response too large'); parts.push(value); }
    return JSON.parse(Buffer.concat(parts).toString());
  } finally { await reader.cancel().catch(() => {}); }
}
