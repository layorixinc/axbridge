import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { open, stat, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { privateDirectory, privatePaths, readPrivate, writePrivate } from '../secrets/vault-files';

const POWERSHELL = () => join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const UNLOCK_FILE = 'service-unlock.dpapi', ENTROPY_FILE = 'service-unlock.entropy', LOG_FILE = 'service.log';

/** Runs a fixed PowerShell program with one base64 JSON request on stdin; returns trimmed stdout. Nothing secret enters argv. */
async function powershell(script: string, request: object): Promise<string> {
  const child = spawn(POWERSHELL(), ['-NoProfile', '-NonInteractive', '-Command', script], { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
  child.stdin.end(Buffer.from(JSON.stringify(request), 'utf8').toString('base64') + '\n');
  const collect = (stream: NodeJS.ReadableStream) => new Promise<string>(resolve => { let text = ''; stream.on('data', (chunk: Buffer) => { text += chunk.toString('utf8'); }); stream.once('end', () => resolve(text)); stream.once('error', () => resolve(text)); });
  const [out, err, code] = await Promise.all([collect(child.stdout), collect(child.stderr), new Promise<number | null>(resolve => child.once('close', resolve))]);
  if (code !== 0) throw new Error('Windows protection operation failed' + (err.trim() ? ': ' + err.trim().split('\n')[0]!.slice(0, 120) : ''));
  return out.trim();
}
const protectScript = String.raw`$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Security
$r = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine())) | ConvertFrom-Json
$plain = [Convert]::FromBase64String($r.plain); $entropy = [Convert]::FromBase64String($r.entropy)
$blob = [Security.Cryptography.ProtectedData]::Protect($plain, $entropy, [Security.Cryptography.DataProtectionScope]::LocalMachine)
[Console]::Out.Write([Convert]::ToBase64String($blob))`;
const unprotectScript = String.raw`$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Security
$r = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine())) | ConvertFrom-Json
$blob = [Convert]::FromBase64String($r.blob); $entropy = [Convert]::FromBase64String($r.entropy)
$plain = [Security.Cryptography.ProtectedData]::Unprotect($blob, $entropy, [Security.Cryptography.DataProtectionScope]::LocalMachine)
[Console]::Out.Write([Convert]::ToBase64String($plain))`;

/** Machine-bound at rest (DPAPI LocalMachine + private random entropy). Not protection against a same-machine administrator. */
export async function protectUnlock(state: string, passphrase: string) {
  const directory = await privateDirectory(state, false);
  if (typeof passphrase !== 'string' || !passphrase || Buffer.byteLength(passphrase) > 4096) throw new TypeError('Invalid passphrase');
  const entropy = randomBytes(32);
  const blob = await powershell(protectScript, { plain: Buffer.from(passphrase, 'utf8').toString('base64'), entropy: entropy.toString('base64') });
  for (const name of [UNLOCK_FILE, ENTROPY_FILE]) { try { await unlink(join(directory, name)); } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; } }
  await writePrivate(join(directory, ENTROPY_FILE), entropy);
  await writePrivate(join(directory, UNLOCK_FILE), Buffer.from(blob, 'base64'));
}
export async function readProtectedUnlock(state: string): Promise<string> {
  const directory = await privateDirectory(state, false), unlock = join(directory, UNLOCK_FILE), entropy = join(directory, ENTROPY_FILE);
  await privatePaths([unlock, entropy]);
  const plain = await powershell(unprotectScript, { blob: Buffer.from(await readPrivate(unlock, 16384)).toString('base64'), entropy: Buffer.from(await readPrivate(entropy, 64)).toString('base64') });
  const passphrase = Buffer.from(plain, 'base64').toString('utf8');
  if (!passphrase) throw new Error('Protected unlock material empty');
  return passphrase;
}

export interface ServiceLog { write(event: string, fields?: Record<string, string | number | boolean>): void; close(): Promise<void> }
/** Owner-private, truncated when it exceeds the cap; never records secrets because status events never carry them. */
export async function openServiceLog(state: string, capBytes = 2 * 1024 * 1024): Promise<ServiceLog> {
  const directory = await privateDirectory(state, false), path = join(directory, LOG_FILE);
  try { await stat(path); } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; await writePrivate(path, new Uint8Array()); }
  await privatePaths([path]);
  let handle = await open(path, 'a'), size = (await handle.stat()).size, queue = Promise.resolve(), closed = false;
  return {
    write(event, fields = {}) {
      if (closed) return;
      const line = Buffer.from(JSON.stringify({ at: new Date().toISOString(), event, ...fields }) + '\n');
      queue = queue.then(async () => {
        if (size + line.length > capBytes) { await handle.truncate(0); size = 0; }
        await handle.write(line); size += line.length;
      }).catch(() => {});
    },
    async close() { closed = true; await queue; await handle.close(); },
  };
}

export function serviceTaskName(state: string) { return 'axbridge-host-' + createHash('sha256').update(state.toLowerCase()).digest('hex').slice(0, 16); }

const registerScript = String.raw`$ErrorActionPreference='Stop'
$r = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine())) | ConvertFrom-Json
$existing = Get-ScheduledTask -TaskName $r.name -ErrorAction SilentlyContinue
$wasRunning = [bool]($existing -and $existing.State -eq 'Running')
if ($wasRunning) { Stop-ScheduledTask -TaskName $r.name; Start-Sleep -Seconds 2 }
$action = New-ScheduledTaskAction -Execute $r.executable -Argument $r.arguments -WorkingDirectory $r.workingDirectory
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
if ($r.mode -eq 'startup') { $trigger = New-ScheduledTaskTrigger -AtStartup; $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType S4U -RunLevel Limited }
else { $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user; $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited }
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $r.name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
$restarted = $false
if ($wasRunning) { Start-ScheduledTask -TaskName $r.name; $restarted = $true }
$task = Get-ScheduledTask -TaskName $r.name
@{ name = $task.TaskName; logonType = [string]$task.Principal.LogonType; runLevel = [string]$task.Principal.RunLevel; state = [string]$task.State; wasRunning = $wasRunning; restarted = $restarted } | ConvertTo-Json -Compress`;
const unregisterScript = String.raw`$ErrorActionPreference='Stop'
$r = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine())) | ConvertFrom-Json
$task = Get-ScheduledTask -TaskName $r.name -ErrorAction SilentlyContinue
if ($task) { if ($task.State -eq 'Running') { Stop-ScheduledTask -TaskName $r.name }; Unregister-ScheduledTask -TaskName $r.name -Confirm:$false }
@{ removed = [bool]$task } | ConvertTo-Json -Compress`;

export function windowsArgument(value: string) { return '"' + value.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/g, '$1$1') + '"'; }
/** logon: AtLogOn + Interactive (owner session, no elevation). startup: AtStartup + S4U (no interactive session needed; registration requires an elevated console). Restart on failure.
 *  Re-running replaces the task definition; a running task is stopped first and started again afterwards so the new executable/arguments take effect. */
export async function installService(input: { state: string; executable: string; args: readonly string[]; mode: 'logon' | 'startup'; name?: string; run?: typeof powershell }) {
  const name = input.name ?? serviceTaskName(input.state), run = input.run ?? powershell;
  let result: string;
  try { result = await run(registerScript, { name, mode: input.mode, executable: input.executable, arguments: input.args.map(windowsArgument).join(' '), workingDirectory: input.state }); }
  catch (error) { throw new Error(input.mode === 'startup' ? 'Registering the startup (S4U) task needs an elevated Administrator console; use logon mode otherwise. ' + (error as Error).message : (error as Error).message); }
  return { name, mode: input.mode, ...JSON.parse(result) as { logonType: string; runLevel: string; state: string; wasRunning: boolean; restarted: boolean } };
}
export async function uninstallService(state: string, taskName?: string) {
  const name = taskName ?? serviceTaskName(state);
  return { name, ...JSON.parse(await powershell(unregisterScript, { name })) as { removed: boolean } };
}

/** Task Scheduler does not restart a task whose process was killed; this in-process supervisor relaunches the host with bounded backoff. */
export async function runServiceSupervisor(options: { signal: AbortSignal; launch(): Promise<number>; sleep(ms: number): Promise<void>; report(event: string, fields?: Record<string, string | number>): void; now?(): number }) {
  const delays = [2000, 4000, 8000, 16000, 30000] as const, now = options.now ?? (() => Date.now());
  let attempt = 0;
  while (!options.signal.aborted) {
    const started = now();
    const code = await options.launch();
    if (options.signal.aborted) return;
    if (now() - started >= 60_000) attempt = 0; // A host that stayed up for a minute earns a fresh backoff.
    const delay = delays[Math.min(attempt, delays.length - 1)]!; attempt++;
    options.report('service_restart_scheduled', { exitCode: code, delayMs: delay });
    await options.sleep(delay);
  }
}
