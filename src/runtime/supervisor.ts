import { spawn } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import type { ManagedProcess, ProcessExit, ProcessSupervisor } from './contracts';
import { digest } from './assets';
import { windowsCommand, windowsJobScript } from './windows-job';

/** No native logs are retained: configs/tokens must not enter routine diagnostics. */
export function createProcessSupervisor(): ProcessSupervisor {
  return {
    async start(executable, args, readiness, signal): Promise<ManagedProcess> {
      if (!isAbsolute(executable.path) || !/^[a-f0-9]{64}$/.test(executable.sha256)
          || digest(await readFile(executable.path)) !== executable.sha256) throw new Error('Native executable digest mismatch');
      signal.throwIfAborted();
      const windows = process.platform === 'win32';
      const command = windows ? join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe') : executable.path;
      const child = spawn(command, windows ? ['-NoProfile', '-NonInteractive', '-Command', windowsJobScript] : [...args], {
        stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true, detached: !windows,
      });
      const lifetime = new AbortController(), exit = Promise.withResolvers<ProcessExit>();
      const owned = Promise.withResolvers<void>();
      let done = false, stopping: Promise<void> | undefined;
      const finish = (code: number | null, term: NodeJS.Signals | null) => {
        done = true; lifetime.abort(); owned.reject(new Error('Native process exited before ownership')); exit.resolve({ code, signal: term });
        signal.removeEventListener('abort', aborted);
      };
      child.once('error', () => finish(null, null));
      child.once('close', finish);
      if (windows) {
        let text = '';
        child.stdout!.on('data', (chunk: Buffer) => { text += chunk.toString(); if (text.includes('owned')) owned.resolve(); if (text.length > 128) void stop(0); });
        child.stdin!.on('error', () => {});
        child.stdin!.write(JSON.stringify({ executable: executable.path, command: windowsCommand([executable.path, ...args]) }) + '\n');
      } else { child.once('spawn', () => owned.resolve()); child.stdout!.resume(); }
      const stop = (graceMs: number): Promise<void> => {
        if (stopping) return stopping;
        lifetime.abort();
        stopping = (async () => {
          if (done) return;
          if (windows) child.stdin!.end();
          else if (child.pid) { try { process.kill(-child.pid, 'SIGTERM'); } catch {} }
          const timer = setTimeout(() => { if (!done) { if (windows) child.kill('SIGKILL'); else if (child.pid) { try { process.kill(-child.pid, 'SIGKILL'); } catch {} } } }, Math.max(0, Math.min(graceMs, 30_000)));
          try { await exit.promise; } finally { clearTimeout(timer); }
        })();
        return stopping;
      };
      const aborted = () => { void stop(1000); };
      signal.addEventListener('abort', aborted, { once: true });
      if (signal.aborted) aborted();
      const ready = (async () => {
        const timer = setTimeout(() => { lifetime.abort(); void stop(0); }, 15_000);
        try {
          await owned.promise;
          await Promise.race([readiness(lifetime.signal), exit.promise.then(() => { throw new Error('Native process exited before readiness'); })]);
          if (done || lifetime.signal.aborted) throw new Error('Native readiness cancelled');
        } catch { await stop(0); throw new Error('Native startup failed'); }
        finally { clearTimeout(timer); }
      })();
      // Caller owns ready; suppress process-global unhandled rejection until it awaits it.
      void ready.catch(() => {});
      return { ready, exited: exit.promise, stop };
    },
  };
}
