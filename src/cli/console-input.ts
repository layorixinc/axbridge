import { StringDecoder } from 'node:string_decoder';
import { readWindowsConsoleSecret } from './windows-input';

export type SecretLineOutcome = { state: 'pending' } | { state: 'done'; value: string } | { state: 'cancelled' } | { state: 'exceeded' };
const BOUND = 16384;

/** Terminal line editing for a secret: Enter completes, Backspace removes one code point, Ctrl+C/Ctrl+D cancel, escape sequences and other control bytes are ignored. */
export function createSecretLineReader(options: { echo: boolean; write: (text: string) => void }) {
  const decoder = new StringDecoder('utf8');
  const characters: string[] = [];
  let length = 0, escape: 'none' | 'escape' | 'csi' = 'none', settled = false;
  return {
    push(chunk: Uint8Array): SecretLineOutcome {
      if (settled) return { state: 'cancelled' };
      for (const character of decoder.write(Buffer.from(chunk))) {
        if (escape === 'csi') { if (/[\x40-\x7e]/.test(character)) escape = 'none'; continue; }
        if (escape === 'escape') { escape = character === '[' ? 'csi' : 'none'; continue; }
        const code = character.codePointAt(0)!;
        if (character === '\r' || character === '\n') { settled = true; return { state: 'done', value: characters.join('') }; }
        if (code === 0x03 || code === 0x04) { settled = true; return { state: 'cancelled' }; }
        if (code === 0x7f || code === 0x08) { const removed = characters.pop(); if (removed !== undefined) { length -= removed.length; if (options.echo) options.write('\b \b'); } continue; }
        if (code === 0x1b) { escape = 'escape'; continue; }
        if (code < 0x20) continue;
        characters.push(character); length += character.length;
        if (options.echo) options.write(character);
        if (length > BOUND) { settled = true; return { state: 'exceeded' }; }
      }
      return { state: 'pending' };
    },
  };
}

function readPosixConsoleSecret(label: string, signal?: AbortSignal, echo = false): Promise<string> {
  if (!process.stdin.isTTY) return Promise.reject(new Error('Hidden terminal input required'));
  if (signal?.aborted) return Promise.reject(new Error('Console input cancelled'));
  const stdin = process.stdin, write = (text: string) => { process.stderr.write(text); };
  const reader = createSecretLineReader({ echo, write });
  return new Promise((resolve, reject) => {
    const previous = stdin.isRaw;
    const finish = (error?: Error, value?: string) => {
      stdin.off('data', data); stdin.off('end', end); stdin.off('error', failed); signal?.removeEventListener('abort', aborted);
      try { stdin.setRawMode(previous); } catch { /* terminal gone */ }
      stdin.pause(); write('\n');
      error ? reject(error) : resolve(value!);
    };
    const data = (chunk: Buffer) => {
      const outcome = reader.push(chunk);
      if (outcome.state === 'done') finish(undefined, outcome.value);
      else if (outcome.state === 'cancelled') finish(new Error('Console input cancelled'));
      else if (outcome.state === 'exceeded') finish(new Error('Console input failed'));
    };
    const end = () => finish(new Error('Console input ended'));
    const failed = () => finish(new Error('Console input failed'));
    const aborted = () => finish(new Error('Console input cancelled'));
    write(label + ': ');
    try { stdin.setRawMode(true); } catch { finish(new Error('Hidden terminal input unavailable')); return; }
    signal?.addEventListener('abort', aborted, { once: true });
    stdin.on('data', data); stdin.once('end', end); stdin.once('error', failed); stdin.resume();
  });
}

/** Hidden by default (secrets). echo=true shows typed characters for non-secret answers such as an origin or email. */
export function readConsoleSecret(label: string, signal?: AbortSignal, echo = false): Promise<string> {
  return process.platform === 'win32' ? readWindowsConsoleSecret(label, signal, echo) : readPosixConsoleSecret(label, signal, echo);
}
