import { readConsoleSecret } from './console-input';
import { FRP_VERSION, type NativeReleaseEntry } from '../runtime/native-release';

/** Interactive consent for the one-time engine download; a non-TTY launch gets no prompt and the caller fails closed. */
export async function consentToNativeDownload(entry: NativeReleaseEntry, directory: string): Promise<boolean> {
  if (!process.stdin.isTTY) return false;
  process.stderr.write(`axbridge needs frp ${FRP_VERSION} (${entry.platform}) to run the tunnel engine. It is not installed yet.\n` +
    `  Download: ${entry.url}\n  SHA-256:  ${entry.sha256}\n  Into:     ${directory}\n` +
    'The archive is verified against the pinned digest before extraction; nothing else is downloaded or changed.\n');
  const answer = await readConsoleSecret('Download now? [y/N]', undefined, true);
  return /^y(es)?$/i.test(answer.trim());
}
