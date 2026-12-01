import * as fs from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Decrypter, identityToRecipient } from 'age-encryption';
import { mock } from 'bun:test';
import * as z from 'zod/v4';
import type { Vault } from '../src/secrets/vault';

function assert(value: unknown, message: string): asserts value { if (!value) throw new Error(message); }
const inputSchema = z.object({ passphrase: z.string(), value: z.string() }).strict();
const replySchema = z.object({ passed: z.boolean(), pid: z.number() });

if (process.argv[2] === '--worker') {
  const mode = process.argv[3], directory = process.argv[4]; assert(mode && directory, 'Missing worker mode/path');
  const input = inputSchema.parse(await new Response(Bun.stdin.stream()).json());
  // Fault injection is confined to this child process, after/before actual filesystem operations.
  // No production fault hook and no shared test-runner module mock is installed.
  if (['crash-before', 'crash-after', 'indeterminate', 'precommit-error'].includes(mode)) {
    const originalRename = fs.rename, originalOpen = fs.open;
    mock.module('node:fs/promises', () => ({ ...fs,
      async rename(source: string, destination: string) {
        if (destination === join(directory, 'secrets.age')) {
          if (mode === 'crash-before') process.exit(71);
          await originalRename(source, destination);
          if (mode === 'crash-after') process.exit(72);
          throw Object.assign(new Error('Injected post-replacement IO error'), { code: 'EIO' });
        }
        return originalRename(source, destination);
      },
      async open(path: string, ...args: [string | number, number?]) {
        if (mode === 'precommit-error' && path.includes('.tmp-')) throw Object.assign(new Error('Injected precommit IO error'), { code: 'EIO' });
        return originalOpen(path, ...args);
      },
    }));
  }
  // Deliberate test module-loading boundary: fs faults must be installed before vault imports.
  const { openVault, VaultCommitIndeterminateError } = await import('../src/secrets/vault');
  const vault = await openVault({ directory, passphrase: input.passphrase });
  try {
    if (mode === 'hold') {
      console.log(JSON.stringify({ passed: true, pid: process.pid }));
      setInterval(() => {}, 1000); await new Promise<never>(() => {});
    } else if (mode === 'read') assert(await vault.get('marker') === input.value, 'Cross-process secret mismatch');
    else if (mode === 'precommit-error') {
      let denied = false; try { await vault.set('marker', input.value); } catch { denied = true; }
      assert(denied && await vault.get('marker') !== input.value, 'Precommit failure lost the old snapshot');
    } else if (mode === 'indeterminate') {
      let indeterminate = false;
      try { await vault.set('marker', input.value); } catch (error) { indeterminate = error instanceof VaultCommitIndeterminateError; }
      let faulted = false; try { await vault.get('marker'); } catch { faulted = true; }
      assert(indeterminate && faulted, 'Indeterminate commit did not fault the vault');
    } else await vault.set('marker', input.value);
    console.log(JSON.stringify({ passed: true, pid: process.pid }));
  } finally { await vault.close(); }
} else {
  const argumentsList = process.argv.slice(2);
  if (argumentsList.length !== 2 || argumentsList[0] !== '--age') throw new Error('Pass --age /verified/age-cli for the complete interoperability proof');
  // Keep the vault out of the static graph so the worker branch can install child-local IO faults.
  const ageExecutable = resolve(argumentsList[1]!);
  const { createVault, openVault } = await import('../src/secrets/vault');
  const root = await fs.mkdtemp(join(tmpdir(), 'axbridge-vault-live-'));
  const directory = join(root, 'vault'), passphrase = crypto.randomUUID(), original = `synthetic-secret-${crypto.randomUUID()}`;
  const children = new Set<ReturnType<typeof spawn>>();
  let vault: Vault | undefined;
  function spawn(mode: string, value = original) {
    const processHandle = Bun.spawn([process.execPath, import.meta.path, '--worker', mode, directory], { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe' });
    processHandle.stdin.write(JSON.stringify({ passphrase, value })); processHandle.stdin.end();
    return processHandle;
  }
  async function run(mode: string, value = original, expectedExit = 0) {
    const child = spawn(mode, value); children.add(child);
    const timer = setTimeout(() => child.kill(), 45_000);
    try {
      const [text, errors, exit] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
      assert(exit === expectedExit, `Worker ${mode} failed (${exit}): ${errors}`);
      if (exit === 0) assert(replySchema.parse(JSON.parse(text)).passed, 'Invalid worker result');
      return child.pid;
    } finally { clearTimeout(timer); children.delete(child); }
  }
  async function inspect(value: string) {
    const reopened = await openVault({ directory, passphrase });
    try { assert(await reopened.get('marker') === value, 'Reopened value mismatch'); } finally { await reopened.close(); }
  }
  async function cli(args: string[], input: string) {
    const child = Bun.spawn([ageExecutable, ...args], { stdin: 'pipe', stdout: 'pipe', stderr: 'pipe' });
    child.stdin.write(input); child.stdin.end();
    const timer = setTimeout(() => child.kill(), 20_000);
    try {
      const [bytes, error, exit] = await Promise.all([new Response(child.stdout).bytes(), new Response(child.stderr).text(), child.exited]);
      assert(exit === 0, `age CLI failed: ${error}`); return bytes;
    } finally { clearTimeout(timer); }
  }
  try {
    vault = await createVault({ directory, passphrase }); await vault.set('marker', original); await vault.close();
    const readerPid = await run('read');
    const holder = spawn('hold'); children.add(holder);
    const holderDeadline = setTimeout(() => holder.kill(), 45_000);
    try {
      const reader = holder.stdout.getReader(); let text = '';
      try {
        while (!text.includes('\n')) { const chunk = await reader.read(); assert(!chunk.done, 'Holder exited before lock'); text += new TextDecoder().decode(chunk.value); }
      } finally { reader.releaseLock(); }
      assert(replySchema.parse(JSON.parse(text)).passed, 'Holder did not acquire vault');
      let rejected = false; try { const unexpected = await openVault({ directory, passphrase }); await unexpected.close(); } catch (error) { rejected = error instanceof Error && /locked/i.test(error.message); }
      assert(rejected, 'Second process acquired an already-owned vault');
      holder.kill(9); await holder.exited;
    } finally { clearTimeout(holderDeadline); holder.kill(); await holder.exited; children.delete(holder); }
    await inspect(original);
    console.log(JSON.stringify({ test: 'cross-process-persistence-lock-and-owner-kill', passed: true, readerPid, holderPid: holder.pid }));
    await run('crash-before', 'not-committed', 71); await inspect(original);
    await run('precommit-error', 'not-committed'); await inspect(original);
    await run('crash-after', 'committed-before-exit', 72); await inspect('committed-before-exit');
    await run('indeterminate', 'committed-with-error'); await inspect('committed-with-error');
    console.log(JSON.stringify({ test: 'precommit-crash-postcommit-crash-and-indeterminate', passed: true, powerLossTest: false }));

    // Actual independent Go age implementation, with identity and plaintext on anonymous pipes only.
    const keyDecrypt = new Decrypter(); keyDecrypt.addPassphrase(passphrase);
    const key = z.object({ identity: z.string(), vaultId: z.string() }).parse(JSON.parse(await keyDecrypt.decrypt(await fs.readFile(join(directory, 'key.age')), 'text')));
    const exported = JSON.parse(new TextDecoder().decode(await cli(['--decrypt', '-i', '-', join(directory, 'secrets.age')], key.identity + '\n'))) as unknown;
    const payload = z.object({ entries: z.array(z.tuple([z.string(), z.string()])) }).parse(exported);
    assert(payload.entries.some(([reference, value]) => reference === 'marker' && value === 'committed-with-error'), 'Go age could not decrypt vault contents');
    const independent = await cli(['--encrypt', '-r', await identityToRecipient(key.identity)], JSON.stringify({ version: 1, vaultId: key.vaultId, revision: 100,
      entries: [['marker', original]] }));
    await fs.writeFile(join(directory, 'secrets.age'), independent); await inspect(original);
    console.log(JSON.stringify({ test: 'independent-go-age-bidirectional-interoperability', passed: true }));

    // Only synthetic test-vault artifacts are inspected for synthetic plaintext markers.
    for (const name of await fs.readdir(directory)) {
      const bytes = await fs.readFile(join(directory, name));
      for (const marker of [original, passphrase, key.identity]) assert(!bytes.includes(Buffer.from(marker)), 'Plaintext leaked to a vault artifact');
    }
    if (process.platform === 'win32') {
      const command = String.raw`$ErrorActionPreference='Stop'; $path=[Console]::In.ReadToEnd(); $acl=Get-Acl -LiteralPath $path; $sid=New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0'); $rule=New-Object System.Security.AccessControl.FileSystemAccessRule($sid,'Read','Allow'); $acl.AddAccessRule($rule); Set-Acl -LiteralPath $path -AclObject $acl`;
      const child = Bun.spawn([join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'), '-NoProfile', '-NonInteractive', '-Command', command], { stdin: 'pipe', stdout: 'ignore', stderr: 'pipe' });
      child.stdin.write(join(directory, 'secrets.age')); child.stdin.end();
      const [, exit] = await Promise.all([new Response(child.stderr).text(), child.exited]); assert(exit === 0, 'ACL failure fixture setup failed');
    } else await fs.chmod(join(directory, 'secrets.age'), 0o644);
    let denied = false; try { const unexpected = await openVault({ directory, passphrase }); await unexpected.close(); } catch (error) { denied = error instanceof Error && /permission/i.test(error.message); }
    assert(denied, 'Broadly readable vault was accepted');
    console.log(JSON.stringify({ test: 'encrypted-artifacts-and-private-permission-barrier', passed: true, platform: process.platform }));
    console.log(JSON.stringify({ test: 'summary', passed: true, isolatedFixturesOnly: true, rebootOrPowerLossVerified: false }));
  } finally {
    for (const child of children) { child.kill(); await child.exited; }
    await vault?.close(); await fs.rm(root, { recursive: true, force: true });
    console.log(JSON.stringify({ test: 'cleanup', temporaryVaultsAndProcessesRemoved: true }));
  }
}
