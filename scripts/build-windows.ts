import { parseArgs } from 'node:util';
import { mkdtemp, readFile, lstat, rm, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { collectProductionNotices, readWindowsReleaseInputs, WINDOWS_RELEASE } from './windows-release';
import { digest } from '../src/runtime/assets';

const { values } = parseArgs({ args: process.argv.slice(2), strict: true, allowPositionals: false,
  options: { 'frp-archive': { type: 'string' }, notices: { type: 'string' }, outfile: { type: 'string' } } });
if (!values['frp-archive'] || !values.notices || !values.outfile) throw new Error('Expected --frp-archive <pinned zip> --notices <reviewed runtime/native text> --outfile <new exe>');
if (process.platform !== 'win32' || process.arch !== 'x64' || Bun.version !== WINDOWS_RELEASE.bun)
  throw new Error(`Windows x64 Bun ${WINDOWS_RELEASE.bun} build runtime required`);
const outfile = resolve(values.outfile);
try { await lstat(outfile); throw new Error('Refusing to overwrite an existing output'); }
catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
const inputs = await readWindowsReleaseInputs(resolve(values['frp-archive']), resolve(values.notices));
const root = fileURLToPath(new URL('../', import.meta.url));
const pkg = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
const npmNotices = await collectProductionNotices(root);
const temporary = await mkdtemp(join(tmpdir(), 'axbridge-windows-build-'));
let built = false;
try {
  const archive = join(temporary, 'frp.zip'); await writeFile(archive, inputs.bytes);
  const quote = (text: string) => "'" + text.replaceAll("'", "''") + "'";
  const script = `$ErrorActionPreference='Stop'; Expand-Archive -LiteralPath ${quote(archive)} -DestinationPath ${quote(join(temporary, 'native'))}`;
  const extract = Bun.spawn([join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
    '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { stdout: 'ignore', stderr: 'pipe' });
  const extractionErrors = new Response(extract.stderr).text();
  if (await extract.exited !== 0) { await extractionErrors; throw new Error('Pinned native archive extraction failed'); }
  await extractionErrors;
  const directory = join(temporary, 'native', `frp_${WINDOWS_RELEASE.frp}_windows_amd64`);
  const native = { frpc: { path: join(directory, 'frpc.exe'), sha256: '' }, frps: { path: join(directory, 'frps.exe'), sha256: '' } };
  for (const entry of Object.values(native)) entry.sha256 = digest(await readFile(entry.path));
  const notices = `axbridge ${pkg.version}\nWindows x64 standalone; Bun ${WINDOWS_RELEASE.bun}; frp ${WINDOWS_RELEASE.frp}\n\n` +
    `Native archive SHA-256: ${WINDOWS_RELEASE.archiveSha256}\n\n${inputs.notices}\n\nfrp LICENSE\n${await readFile(join(directory, 'LICENSE'), 'utf8')}\n\nProduction npm notices\n${npmNotices}`;
  const worker = await Bun.build({ entrypoints: [join(root, 'src/secrets/vault-key-worker.ts')], target: 'bun', format: 'cjs', env: 'disable' });
  if (!worker.success || worker.outputs.length !== 1) throw new Error('Vault worker build failed');
  const workerSource = await worker.outputs[0]!.text();
  if (!workerSource) throw new Error('Vault worker build is empty');
  const embeddedPath = join(root, 'src/runtime/embedded-release.ts');
  const embeddedSource = `import frpc from ${JSON.stringify(native.frpc.path)} with { type: 'file' };\n` +
    `import frps from ${JSON.stringify(native.frps.path)} with { type: 'file' };\n` +
    `export const embeddedRelease = {version:${JSON.stringify(pkg.version)},bunVersion:${JSON.stringify(WINDOWS_RELEASE.bun)},frpVersion:${JSON.stringify(WINDOWS_RELEASE.frp)},notices:${JSON.stringify(notices)},` +
    `native:{frpc:{path:frpc,sha256:${JSON.stringify(native.frpc.sha256)}},frps:{path:frps,sha256:${JSON.stringify(native.frps.sha256)}}}};`;
  const executable = await Bun.build({ entrypoints: [join(root, 'src/main.ts')], target: 'bun', env: 'disable',
    define: { AXBRIDGE_VAULT_WORKER_SOURCE: JSON.stringify(workerSource) },
    plugins: [{ name: 'trusted-embedded-release', setup(build) {
      build.onLoad({ filter: /[/\\]runtime[/\\]embedded-release\.ts$/ }, args => args.path === embeddedPath
        ? { contents: embeddedSource, loader: 'ts', resolveDir: root } : undefined);
    } }],
    compile: { target: 'bun-windows-x64', outfile, autoloadDotenv: false, autoloadBunfig: false,
      autoloadTsconfig: false, autoloadPackageJson: false,
      windows: { title: 'axbridge', publisher: 'Layorix', version: `${pkg.version}.0`, description: 'Authenticated local application bridge' } } });
  if (!executable.success) throw new Error('Standalone application build failed');
  built = true;
  console.log(JSON.stringify({ event: 'windows-artifact-built', outfile, version: pkg.version, bun: Bun.version, frp: WINDOWS_RELEASE.frp,
    archiveSha256: WINDOWS_RELEASE.archiveSha256, sha256: digest(await readFile(outfile)), bytes: (await lstat(outfile)).size,
    native: { frpc: native.frpc.sha256, frps: native.frps.sha256 }, noticeSha256: digest(Buffer.from(notices)) }));
} finally {
  await rm(temporary, { recursive: true, force: true });
  if (!built) await rm(outfile, { force: true });
}
