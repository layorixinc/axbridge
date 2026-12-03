import { join } from 'node:path';
import type { Subprocess } from 'bun';

/** Real scheduling gap for one verifier-owned PID, never a machine power-state operation. */
export async function pauseOwnedProcess(child: Subprocess, expectedConfig: string, milliseconds: number) {
  if (process.platform !== 'win32' || child.exitCode !== null || !Number.isInteger(milliseconds) || milliseconds < 1000 || milliseconds > 90000)
    throw new Error('Invalid owned pause target or duration');
  const quote = (value: string) => "'" + value.replaceAll("'", "''") + "'";
  const script = `$ErrorActionPreference='Stop'
$p=Get-CimInstance Win32_Process -Filter 'ProcessId=${child.pid}'
if(!$p -or !$p.CommandLine.Contains(${quote(expectedConfig)})){throw 'Owned pause identity mismatch'}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class OwnedDebugPause {
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool DebugActiveProcess(uint pid);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool WaitForDebugEvent(IntPtr value,uint timeout);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool DebugActiveProcessStop(uint pid);
}
'@
if(![OwnedDebugPause]::DebugActiveProcess(${child.pid})){throw 'Owned debug attach failed'}
$buffer=[Runtime.InteropServices.Marshal]::AllocHGlobal(1024)
try {
 if(![OwnedDebugPause]::WaitForDebugEvent($buffer,10000)){throw 'Owned debug event missing'}
 Write-Output 'owned-pause-started'
 Start-Sleep -Milliseconds ${milliseconds}
} finally {
 [Runtime.InteropServices.Marshal]::FreeHGlobal($buffer)
 if(![OwnedDebugPause]::DebugActiveProcessStop(${child.pid})){throw 'Owned debug detach failed'}
}`;
  const debuggerProcess = Bun.spawn([join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
    '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { stdin: 'ignore', stdout: 'pipe', stderr: 'pipe' });
  const started = Promise.withResolvers<void>();
  const collected = (async () => {
    let text = '';
    for await (const chunk of debuggerProcess.stdout) { text += new TextDecoder().decode(chunk); if (text.includes('owned-pause-started')) started.resolve(); }
  })();
  const stderr = new Response(debuggerProcess.stderr).text();
  const finished = (async () => {
    const code = await debuggerProcess.exited; await collected; await stderr;
    if (code !== 0) throw new Error('Owned process pause/detach failed');
  })();
  void finished.then(() => started.reject(new Error('Owned pause exited before readiness')), error => started.reject(error));
  try { await started.promise; } catch (error) { await finished.catch(() => {}); throw error; }
  return { finished };
}
