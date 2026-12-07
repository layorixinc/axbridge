import { expect, test } from 'bun:test';
import { createSecretLineReader } from '../src/cli/console-input';

function feed(reader: ReturnType<typeof createSecretLineReader>, ...chunks: (string | Uint8Array)[]) {
  let outcome: ReturnType<typeof reader.push> = { state: 'pending' };
  for (const chunk of chunks) {
    outcome = reader.push(typeof chunk === 'string' ? new TextEncoder().encode(chunk) : chunk);
    if (outcome.state !== 'pending') return outcome;
  }
  return outcome;
}

test('a secret line completes on Enter, keeps UTF-8 split across chunks and never echoes by default', () => {
  const echoed: string[] = [];
  const reader = createSecretLineReader({ echo: false, write: text => echoed.push(text) });
  const bytes = new TextEncoder().encode('한글-pass');
  expect(feed(reader, bytes.subarray(0, 2), bytes.subarray(2), '\r')).toEqual({ state: 'done', value: '한글-pass' });
  expect(echoed).toEqual([]);
});

test('backspace removes one code point (including astral characters) and echo mode shows typed characters only', () => {
  const echoed: string[] = [];
  const reader = createSecretLineReader({ echo: true, write: text => echoed.push(text) });
  expect(feed(reader, 'ab😀', '\x7f', '\x08', 'c', '\n')).toEqual({ state: 'done', value: 'ac' });
  expect(echoed.join('')).toBe('ab😀\b \b\b \bc');
});

test('Ctrl+C cancels, other control bytes are ignored, and the bound is enforced', () => {
  expect(feed(createSecretLineReader({ echo: false, write: () => {} }), 'ab\x03')).toEqual({ state: 'cancelled' });
  expect(feed(createSecretLineReader({ echo: false, write: () => {} }), '\x1b[Aab\t\n')).toEqual({ state: 'done', value: 'ab' });
  expect(feed(createSecretLineReader({ echo: false, write: () => {} }), 'x'.repeat(16385))).toEqual({ state: 'exceeded' });
});

test('Ctrl+D on an empty line ends input instead of hanging', () => {
  expect(feed(createSecretLineReader({ echo: false, write: () => {} }), '\x04')).toEqual({ state: 'cancelled' });
});
