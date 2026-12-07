import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { StringDecoder } from 'node:string_decoder';

// Console.ReadKey(intercept: true) avoids Bun 1.4.2's failing Windows raw-mode path.
// Only the completed UTF-8 value crosses the private stdout pipe; never argv or terminal output.
const readKeyScript = String.raw`
$ErrorActionPreference = 'Stop'
try {
  Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AxbridgeConsoleInput {
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetConsoleCtrlHandler(IntPtr handler,bool add);
 public static void EnableControlC() { if(!SetConsoleCtrlHandler(IntPtr.Zero,false)) throw new Exception("Console control unavailable"); }
}
'@
  [AxbridgeConsoleInput]::EnableControlC()
  [Console]::Error.Write($heading + ': ')
  $builder = New-Object Text.StringBuilder
  while ($true) {
    $key = [Console]::ReadKey($true)
    if ($key.KeyChar -eq [char]3 -or ($key.Key -eq [ConsoleKey]::C -and ($key.Modifiers -band [ConsoleModifiers]::Control))) { throw 'Input cancelled' }
    if ($key.Key -eq [ConsoleKey]::Enter) { break }
    if ($key.Key -eq [ConsoleKey]::Backspace) {
      if ($builder.Length -gt 0) {
        $count = 1
        if ($builder.Length -gt 1 -and [Char]::IsLowSurrogate($builder[$builder.Length-1]) -and [Char]::IsHighSurrogate($builder[$builder.Length-2])) { $count = 2 }
        $builder.Length = $builder.Length - $count
        if ($echo) { [Console]::Error.Write([string][char]8 + ' ' + [string][char]8) }
      }
    } elseif (-not [Char]::IsControl($key.KeyChar)) {
      [void]$builder.Append($key.KeyChar)
      if ($echo) { [Console]::Error.Write($key.KeyChar) }
      if ($builder.Length -gt 16384) { throw 'Input exceeds bound' }
    }
  }
  $bytes = [Text.Encoding]::UTF8.GetBytes($builder.ToString())
  $stream = [Console]::OpenStandardOutput()
  $stream.Write($bytes, 0, $bytes.Length)
  $stream.Flush()
} catch { exit 1 } finally { [Console]::Error.WriteLine() }
exit 0
`;
/** Hidden by default (secrets). echo=true shows typed characters for non-secret answers such as an origin or email. */
export function readWindowsConsoleSecret(label: string, signal?: AbortSignal, echo = false): Promise<string> {
  if (process.platform !== 'win32' || !process.stdin.isTTY) return Promise.reject(new Error('Windows console input required'));
  if (signal?.aborted) return Promise.reject(new Error('Console input cancelled'));
  process.stdin.pause();
  const powershell = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = `$heading = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${Buffer.from(label, 'utf8').toString('base64')}'))\n$echo = $${echo ? 'true' : 'false'}\n` + readKeyScript;
  const child = spawn(powershell, ['-NoProfile', '-NonInteractive', '-Command', script], { stdio: ['inherit', 'pipe', 'inherit'] });
  return new Promise((resolve, reject) => {
    const aborted = () => { child.kill(); };
    signal?.addEventListener('abort', aborted, { once: true });
    if (signal?.aborted) aborted();
    const decoder = new StringDecoder('utf8'); let text = '', size = 0, exceeded = false;
    child.stdout!.on('data', (bytes: Buffer) => { size += bytes.length; if (size > 65536) { exceeded = true; child.kill(); } else text += decoder.write(bytes); });
    child.once('error', () => reject(new Error('Console input failed')));
    child.once('close', code => {
      signal?.removeEventListener('abort', aborted);
      code === 0 && !exceeded ? resolve(text + decoder.end()) : reject(new Error('Console input failed'));
    });
  });
}
