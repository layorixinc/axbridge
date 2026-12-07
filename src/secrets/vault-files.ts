import { closeSync, constants, openSync } from 'node:fs';
import { lstat, mkdir, open, realpath, rename, unlink } from 'node:fs/promises';
import { dirname, isAbsolute, join, parse, resolve, sep } from 'node:path';

export class VaultCommitIndeterminateError extends Error {
  constructor() { super('Vault commit indeterminate; close and reopen before further access'); this.name = 'VaultCommitIndeterminateError'; }
}

// Only paths/modes cross this pipe. Never pass credentials to PowerShell.
const aclScript = String.raw`
$ErrorActionPreference = 'Stop'
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
foreach ($path in $request.paths) {
  if ($request.create) {
    $acl = if ($request.create -eq 'directory') { New-Object System.Security.AccessControl.DirectorySecurity } else { New-Object System.Security.AccessControl.FileSecurity }
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true, $false)
    $inheritance = if ($request.create -eq 'directory') { 'ContainerInherit,ObjectInherit' } else { 'None' }
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inheritance, 'None', 'Allow')
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $path -AclObject $acl
  }
  $acl = Get-Acl -LiteralPath $path
  if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $sid.Value) { throw 'Unsafe vault owner' }
  $allowed = $false
  foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -eq 'Allow') {
      if ($rule.IdentityReference.Value -ne $sid.Value) { throw 'Unsafe vault permissions' }
      $allowed = $true
    }
  }
  if (!$allowed) { throw 'Vault owner access missing' }
}
`;

async function windowsPermissions(paths: string[], create: 'directory' | 'file' | false = false) {
  const executable = join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const child = Bun.spawn([executable, '-NoProfile', '-NonInteractive', '-Command', aclScript], { stdin: 'pipe', stdout: 'ignore', stderr: 'pipe' });
  const timer = setTimeout(() => child.kill(), 10_000);
  try {
    child.stdin.write(JSON.stringify({ paths, create })); child.stdin.end();
    const [, exit] = await Promise.all([new Response(child.stderr).text(), child.exited]);
    if (exit !== 0) throw new Error('Vault ownership/permissions check failed');
  } finally { clearTimeout(timer); }
}

async function noLinks(path: string) {
  const absolute = resolve(path), root = parse(absolute).root;
  let current = root;
  for (const component of absolute.slice(root.length).split(sep).filter(Boolean)) {
    current = join(current, component);
    if ((await lstat(current)).isSymbolicLink()) throw new Error('Vault paths must not contain links');
  }
}

export async function privateDirectory(path: string, create: boolean): Promise<string> {
  if (typeof path !== 'string' || !isAbsolute(path) || path.includes('\0') || resolve(path) === parse(resolve(path)).root) throw new TypeError('An absolute private vault directory is required');
  if (!['win32', 'linux', 'darwin'].includes(process.platform)) throw new Error('Unsupported vault filesystem platform');
  await noLinks(dirname(path));
  if (create) {
    await mkdir(path, { mode: 0o700 }); // Explicit create only. Never take over an existing directory.
    if (process.platform === 'win32') await windowsPermissions([path], 'directory');
  }
  await noLinks(path);
  const directory = await realpath(path), stat = await lstat(directory);
  if (!stat.isDirectory()) throw new Error('Vault directory required');
  await privatePaths([directory]);
  return directory;
}

export async function privatePaths(paths: string[]) {
  for (const path of paths) {
    const stat = await lstat(path);
    if (stat.isSymbolicLink() || (!stat.isDirectory() && !stat.isFile()) || (stat.isFile() && stat.nlink !== 1)) throw new Error('Unsafe vault file/link');
    if (process.platform !== 'win32' && (stat.uid !== process.getuid!() || (stat.mode & 0o077) !== 0)) throw new Error('Unsafe vault ownership/permissions');
  }
  if (process.platform === 'win32') await windowsPermissions(paths);
}

const readFlags = constants.O_RDONLY | (process.platform === 'win32' ? 0 : constants.O_NOFOLLOW);
export async function readPrivate(path: string, maximum: number): Promise<Uint8Array> {
  const file = await open(path, readFlags);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.size === 0 || stat.size > maximum) throw new Error('Invalid vault file size/type');
    // The private directory excludes other OS users; same-user compromise is outside this boundary.
    const bytes = new Uint8Array(stat.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset !== stat.size) throw new Error('Vault file changed while reading');
    return bytes.subarray(0, offset);
  } finally { await file.close(); }
}

/** SQLite creates its file with the process umask and its journals inherit that mode; on POSIX create the (empty) database owner-only first. */
export function privateSqliteSync(path: string) {
  if (process.platform === 'win32') return;
  let fd: number;
  try { fd = openSync(path, 'wx', 0o600); } catch (error) { if ((error as NodeJS.ErrnoException).code === 'EEXIST') return; throw error; }
  closeSync(fd);
}
export async function writePrivate(path: string, bytes: Uint8Array) {
  const file = await open(path, 'wx', 0o600);
  try {
    try { await file.writeFile(bytes); await file.sync(); } finally { await file.close(); }
    // Elevated Windows tokens may otherwise assign BUILTIN\Administrators as the new file's owner.
    if (process.platform === 'win32') await windowsPermissions([path], 'file');
  } catch (error) {
    try { await unlink(path); }
    catch (cleanupError) { throw new AggregateError([error, cleanupError], 'Private file write cleanup failed'); }
    throw error;
  }
}

export async function syncDirectory(directory: string) {
  // Node/Bun cannot flush Windows directory handles. Sync files before/after rename there;
  // no claim of tested power-loss durability follows from a successful replacement.
  if (process.platform === 'win32') return;
  const file = await open(directory, constants.O_RDONLY | constants.O_DIRECTORY);
  try { await file.sync(); } finally { await file.close(); }
}

export async function atomicReplace(path: string, bytes: Uint8Array) {
  const temporary = join(dirname(path), `.tmp-${crypto.randomUUID()}`);
  let replacing = false;
  let failure: unknown;
  try {
    await writePrivate(temporary, bytes);
    await privatePaths([path, temporary]);
    replacing = true;
    await rename(temporary, path);
    if (process.platform === 'win32') {
      const file = await open(path, 'r+');
      try { await file.sync(); } finally { await file.close(); }
    }
    await syncDirectory(dirname(path));
  } catch (error) {
    failure = replacing ? new VaultCommitIndeterminateError() : error;
  }
  try { await unlink(temporary); } catch (error) {
    if (!(error && typeof error === 'object' && 'code' in error && error.code === 'ENOENT')) failure ??= error;
  }
  if (failure) throw failure;
}
