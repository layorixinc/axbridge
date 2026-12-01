import * as z from 'zod/v4';
import { StringDecoder } from 'node:string_decoder';
import type { Command } from '../cli';
import { readConsoleSecret } from './windows-input';

const secret = z.string().min(1).max(16384).refine(value => !value.includes('\0'));
const packet = { passphrase: secret.max(4096) };
export interface SecretPacket { passphrase: string; confirmPassphrase?: string; ownerToken?: string; issuerRegistrationToken?: string; enrollmentToken?: string; approvedEndpoint?: string }
export function parseSecretPacket(command: Command, input: unknown, endpoint?: string): SecretPacket {
  const schema = command.init ? command.role === 'host'
    ? z.object({ ...packet, confirmPassphrase: secret.max(4096), ownerToken: secret, issuerRegistrationToken: secret }).strict()
    : z.object({ ...packet, confirmPassphrase: secret.max(4096), enrollmentToken: z.string().regex(/^axenr1_[A-Za-z0-9_-]{43}$/), approvedEndpoint: z.string().max(4096) }).strict()
    : z.object(packet).strict();
  const parsed = schema.safeParse(input);
  if (!parsed.success) throw new Error('Invalid secret input');
  const result: SecretPacket = parsed.data;
  if (command.init && result.passphrase !== result.confirmPassphrase) throw new Error('Passphrase confirmation mismatch');
  if (command.init && command.role === 'connector' && result.approvedEndpoint !== endpoint) throw new Error('Exact local endpoint approval required');
  return result;
}
async function line(): Promise<string> {
  process.stdin.resume();
  return new Promise((resolve, reject) => {
    const decoder = new StringDecoder('utf8'); let text = '', bytes = 0;
    const finish = (error?: Error) => {
      process.stdin.off('data', data); process.stdin.off('end', end); process.stdin.off('error', failed);
      process.stdin.pause(); error ? reject(error) : resolve(text);
    };
    const data = (chunk: Buffer) => {
      bytes += chunk.length; if (bytes > 65536) { finish(new Error('Secret input exceeds bound')); return; }
      for (const character of decoder.write(chunk)) {
        if (character === '\r' || character === '\n') { finish(); return; }
        text += character;
      }
    };
    const end = () => finish(text ? undefined : new Error('Secret input ended'));
    const failed = () => finish(new Error('Secret input failed'));
    process.stdin.on('data', data); process.stdin.once('end', end); process.stdin.once('error', failed);
  });
}
function prompt(label: string) { return readConsoleSecret(label); }
export async function readSecrets(command: Command, endpoint?: string): Promise<SecretPacket> {
  if (command.secretsStdin) {
    if (process.stdin.isTTY) throw new Error('--secrets-stdin requires a pipe');
    let value: unknown;
    try { value = JSON.parse(await line()); } catch { throw new Error('Invalid bounded stdin secret packet'); }
    return parseSecretPacket(command, value, endpoint);
  }
  if (!process.stdin.isTTY) throw new Error('Hidden terminal input required; select --secrets-stdin explicitly for a pipe');
  const value: SecretPacket = { passphrase: await prompt('Vault passphrase') };
  if (command.init) {
    value.confirmPassphrase = await prompt('Confirm vault passphrase');
    if (command.role === 'host') {
      value.ownerToken = await prompt('Reviewed owner access token');
      value.issuerRegistrationToken = await prompt('Issuer registration token');
    } else {
      value.approvedEndpoint = await prompt(`Approve local destination by repeating ${endpoint}`);
      value.enrollmentToken = await prompt('One-use enrollment token');
    }
  }
  return parseSecretPacket(command, value, endpoint);
}

export function shutdownInput(controller: AbortController): () => void {
  const stop = () => controller.abort(), reader = new AbortController();
  const data = (chunk: Buffer) => { const text = chunk.toString(); if (text.trim() === 'q' || text.includes('\u0003')) stop(); };
  process.on('SIGINT', stop); process.on('SIGTERM', stop);
  if (process.stdin.isTTY) {
    void (async () => {
      while (!reader.signal.aborted) {
        const value = await readConsoleSecret('Enter q then Enter, or Ctrl+C, to stop', reader.signal);
        if (value.trim() === 'q' || value.includes('\u0003')) { stop(); return; }
      }
    })().catch(() => { if (!reader.signal.aborted) stop(); });
  } else { process.stdin.on('data', data); process.stdin.resume(); }
  return () => { reader.abort(); process.off('SIGINT', stop); process.off('SIGTERM', stop); process.stdin.off('data', data); process.stdin.pause(); };
}
