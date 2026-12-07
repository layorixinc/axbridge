// POSIX native guardian: spawned by the supervisor with `bun`, it owns one native engine for the
// lifetime of its stdin pipe. Parent death closes that pipe; the guardian then terminates the engine
// (SIGTERM, SIGKILL after the grace), removes the owned artifacts and exits with the engine's code.
// One JSON line on stdin carries the request; argv never does. Engine output is discarded here.
import { unlink } from 'node:fs/promises';
import { basename, isAbsolute } from 'node:path';

const GRACE_MS = 5000;
const line = await new Promise<string>((resolve, reject) => {
  let text = '';
  process.stdin.on('data', (chunk: Buffer) => { text += chunk.toString('utf8'); if (text.length > 65536) reject(new Error('Guardian request too large')); const end = text.indexOf('\n'); if (end >= 0) resolve(text.slice(0, end)); });
  process.stdin.once('end', () => reject(new Error('Guardian request missing')));
  process.stdin.once('error', reject);
});
const request = JSON.parse(line) as { executable: string; args: string[]; artifacts: string[] };
if (!isAbsolute(request.executable) || !Array.isArray(request.args) || !request.args.every(a => typeof a === 'string')
    || !Array.isArray(request.artifacts) || request.artifacts.length > 4
    || !request.artifacts.every(path => isAbsolute(path) && /^(frps|frpc)-[a-f0-9-]{36}\.(json|jwt)$/.test(basename(path)))) throw new Error('Invalid guardian request');

const engine = Bun.spawn([request.executable, ...request.args], { stdin: 'ignore', stdout: 'ignore', stderr: 'ignore' });
process.stdout.write('owned\n');
let killTimer: ReturnType<typeof setTimeout> | undefined;
const terminate = () => {
  if (killTimer) return;
  try { engine.kill('SIGTERM'); } catch { /* already gone */ }
  killTimer = setTimeout(() => { try { engine.kill('SIGKILL'); } catch { /* already gone */ } }, GRACE_MS);
};
process.stdin.once('end', terminate); process.stdin.once('close', terminate); process.stdin.once('error', terminate);
process.on('SIGTERM', terminate); process.on('SIGINT', terminate); process.on('SIGHUP', terminate);
const code = await engine.exited;
if (killTimer) clearTimeout(killTimer);
for (const path of request.artifacts) { try { await unlink(path); } catch { /* best effort; the owner refuses stale artifacts on the next start */ } }
process.exit(code);
