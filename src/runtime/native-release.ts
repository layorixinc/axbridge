import { join, basename } from 'node:path';
import { lstat, mkdtemp, readdir, readFile, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import * as z from 'zod/v4';
import { digest } from './assets';
import { axbridgeHome } from '../config/home';
import { privateDirectory, privatePaths, readPrivate, writePrivate } from '../secrets/vault-files';

/** Pinned upstream release; archive digests are copied from the published frp_sha256_checksums.txt. */
export const FRP_VERSION = '0.72.0';
export const NATIVE_RELEASES: Readonly<Record<string, { readonly asset: string; readonly sha256: string }>> = Object.freeze({
  'win32-x64': { asset: `frp_${FRP_VERSION}_windows_amd64.zip`, sha256: '5197c1b69564089cdc229fc1260a0e25db1e722b1b7db45fe1542c3c43edf9ae' },
  'linux-x64': { asset: `frp_${FRP_VERSION}_linux_amd64.tar.gz`, sha256: 'daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804' },
  'linux-arm64': { asset: `frp_${FRP_VERSION}_linux_arm64.tar.gz`, sha256: '02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf' },
  'darwin-x64': { asset: `frp_${FRP_VERSION}_darwin_amd64.tar.gz`, sha256: '60439dc6bf794c4182a1a4cac147d642f839d55201607208979eb23aecd09be9' },
  'darwin-arm64': { asset: `frp_${FRP_VERSION}_darwin_arm64.tar.gz`, sha256: '6e8576c5b6b9914a86850f6ff4fb81c5a09e706f91f70f64d5f398558bdc9db8' },
});
export interface NativeReleaseEntry { readonly platform: string; readonly asset: string; readonly sha256: string; readonly url: string }
export function nativeReleaseFor(platform = process.platform, arch = process.arch): NativeReleaseEntry {
  const key = `${platform}-${arch}`, entry = NATIVE_RELEASES[key];
  if (!entry) throw new Error(`No pinned frp ${FRP_VERSION} build for ${key}; supply "asset" in the configuration instead`);
  return { platform: key, ...entry, url: `https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}/${entry.asset}` };
}
export const nativeReleaseDirectory = () => join(axbridgeHome(), 'native', `frp-${FRP_VERSION}`);

const MAX_ARCHIVE = 64 * 1024 * 1024;
const ALLOWED_HOST = /^(github\.com|[a-z0-9-]+\.githubusercontent\.com)$/;
/** Fixed URL, one redirect at most and only to GitHub release hosts, bounded body, digest verified before anything is written. */
export async function downloadNativeArchive(entry: NativeReleaseEntry, fetcher: typeof fetch = fetch): Promise<Uint8Array> {
  let url = new URL(entry.url);
  for (let hop = 0; ; hop++) {
    if (url.protocol !== 'https:' || !ALLOWED_HOST.test(url.hostname)) throw new Error('Native download redirected outside GitHub release hosts');
    const response = await fetcher(url, { redirect: 'manual', signal: AbortSignal.timeout(120_000) });
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location'); await response.body?.cancel();
      if (!location || hop >= 1) throw new Error('Native download redirect refused');
      url = new URL(location, url); continue;
    }
    if (!response.ok) { await response.body?.cancel(); throw new Error(`Native download failed (HTTP ${response.status})`); }
    const declared = Number(response.headers.get('content-length') ?? 0);
    if (declared > MAX_ARCHIVE) { await response.body?.cancel(); throw new Error('Native archive too large'); }
    const parts: Uint8Array[] = []; let size = 0;
    for await (const chunk of response.body ?? []) { size += chunk.length; if (size > MAX_ARCHIVE) throw new Error('Native archive too large'); parts.push(chunk); }
    const bytes = Buffer.concat(parts);
    if (digest(bytes) !== entry.sha256) throw new Error('Native archive digest mismatch');
    return bytes;
  }
}

const ManifestSchema = z.object({ version: z.literal(1), frp: z.literal(FRP_VERSION), platform: z.string(), archiveSha256: z.string().regex(/^[a-f0-9]{64}$/),
  engines: z.object({ frps: z.string().regex(/^[a-f0-9]{64}$/), frpc: z.string().regex(/^[a-f0-9]{64}$/) }).strict() }).strict();
export interface InstalledNativeRelease { readonly directory: string; readonly version: string; readonly notices: string;
  readonly engines: Readonly<Record<'frps' | 'frpc', { readonly path: string; readonly sha256: string }>> }
const engineFile = (engine: 'frps' | 'frpc') => engine + (process.platform === 'win32' ? '.exe' : '');

/** Verified view of an installed directory; null when absent. Any inconsistency is an error, never a silent re-download. */
export async function readInstalledNativeRelease(directory = nativeReleaseDirectory()): Promise<InstalledNativeRelease | null> {
  try { await lstat(join(directory, 'manifest.json')); } catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null; throw error; }
  const root = await privateDirectory(directory, false);
  const manifest = ManifestSchema.parse(JSON.parse(new TextDecoder().decode(await readPrivate(join(root, 'manifest.json'), 4096))));
  const engines = {} as Record<'frps' | 'frpc', { path: string; sha256: string }>;
  for (const engine of ['frps', 'frpc'] as const) {
    const path = join(root, engineFile(engine)); await privatePaths([path]);
    if (digest(await readPrivate(path, 256 * 1024 * 1024)) !== manifest.engines[engine]) throw new Error(`Installed native ${engine} digest mismatch; remove ${root} and start again`);
    engines[engine] = { path, sha256: manifest.engines[engine] };
  }
  const notices = new TextDecoder().decode(await readPrivate(join(root, 'NOTICE'), 65536));
  if (!notices.trim()) throw new Error('Installed native notices missing');
  return { directory: root, version: manifest.frp, notices, engines };
}

async function privateDirectoryOrExisting(path: string): Promise<string> {
  try { return await privateDirectory(path, true); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error; return privateDirectory(path, false); }
}
async function findFile(directory: string, name: string): Promise<string | null> {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) { const found = await findFile(path, name); if (found) return found; }
    else if (entry.isFile() && basename(path) === name) return path;
  }
  return null;
}
/** Extracts a digest-verified archive with the tar CLI (bsdtar reads zip on Windows) and installs both engines plus the archive LICENSE privately. */
export async function installNativeRelease(input: { directory: string; entry: NativeReleaseEntry; archive: Uint8Array }): Promise<InstalledNativeRelease> {
  if (digest(input.archive) !== input.entry.sha256) throw new Error('Native archive digest mismatch');
  // macOS tmpdir lives under a symlink (/var -> /private/var); the vault checks refuse linked paths, so stage under the resolved path.
  const staging = await mkdtemp(join(await realpath(tmpdir()), 'axbridge-native-'));
  try {
    const archive = join(staging, input.entry.asset);
    await writePrivate(archive, input.archive);
    const extracted = join(staging, 'extracted'); await privateDirectory(extracted, true);
    const tar = Bun.spawn(['tar', '-xf', archive, '-C', extracted], { stdin: 'ignore', stdout: 'ignore', stderr: 'pipe' });
    const errors = new Response(tar.stderr).text();
    if (await tar.exited !== 0) throw new Error('Native archive extraction failed: ' + (await errors).trim().split('\n')[0]?.slice(0, 160));
    const sources = { frps: await findFile(extracted, engineFile('frps')), frpc: await findFile(extracted, engineFile('frpc')), license: await findFile(extracted, 'LICENSE') };
    if (!sources.frps || !sources.frpc || !sources.license) throw new Error('Native archive layout unexpected');
    const notices = `frp ${FRP_VERSION} (${input.entry.asset}; archive SHA-256 ${input.entry.sha256})\n\nfrp LICENSE\n${await readFile(sources.license, 'utf8')}`;
    const root = await privateDirectoryOrExisting(input.directory);
    for (const name of ['manifest.json', 'NOTICE', engineFile('frps'), engineFile('frpc')]) await rm(join(root, name), { force: true });
    const engines = {} as Record<'frps' | 'frpc', { path: string; sha256: string }>;
    for (const engine of ['frps', 'frpc'] as const) {
      const bytes = await readFile(sources[engine]!), path = join(root, engineFile(engine));
      await writePrivate(path, bytes); engines[engine] = { path, sha256: digest(bytes) };
    }
    await writePrivate(join(root, 'NOTICE'), new TextEncoder().encode(notices));
    const manifest = { version: 1, frp: FRP_VERSION, platform: input.entry.platform, archiveSha256: input.entry.sha256, engines: { frps: engines.frps.sha256, frpc: engines.frpc.sha256 } };
    await writePrivate(join(root, 'manifest.json'), new TextEncoder().encode(JSON.stringify(manifest)));
    return (await readInstalledNativeRelease(root))!;
  } finally { await rm(staging, { recursive: true, force: true }); }
}

export interface EnsureNativeOptions {
  directory?: string;
  /** Asks the operator; absent means a non-interactive launch that must fail closed when the engine is missing. */
  consent?: (entry: NativeReleaseEntry, directory: string) => Promise<boolean>;
  fetcher?: typeof fetch;
  report?: (event: string, fields: Record<string, string | number>) => void;
}
/** Installed → returned as-is. Missing → explicit consent, download, verify, install. Never runs without consent. */
export async function ensureNativeRelease(options: EnsureNativeOptions = {}): Promise<InstalledNativeRelease> {
  const directory = options.directory ?? nativeReleaseDirectory();
  const installed = await readInstalledNativeRelease(directory);
  if (installed) return installed;
  const entry = nativeReleaseFor();
  if (!options.consent) throw new Error(`frp ${FRP_VERSION} is not installed at ${directory}; start interactively once to download it with consent`);
  if (!await options.consent(entry, directory)) throw new Error('Native engine download declined');
  if (!options.directory) { await privateDirectoryOrExisting(axbridgeHome()); await privateDirectoryOrExisting(join(axbridgeHome(), 'native')); }
  options.report?.('native_download_started', { frp: FRP_VERSION, asset: entry.asset, url: entry.url });
  const archive = await downloadNativeArchive(entry, options.fetcher);
  const result = await installNativeRelease({ directory, entry, archive });
  options.report?.('native_installed', { frp: FRP_VERSION, directory: result.directory, frps: result.engines.frps.sha256, frpc: result.engines.frpc.sha256 });
  return result;
}
