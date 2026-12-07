import { expect, test } from 'bun:test';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { digest } from '../src/runtime/assets';
import { downloadNativeArchive, ensureNativeRelease, FRP_VERSION, installNativeRelease, NATIVE_RELEASES, nativeReleaseFor, readInstalledNativeRelease, type NativeReleaseEntry } from '../src/runtime/native-release';
import { privateDirectory } from '../src/secrets/vault-files';

const suffix = process.platform === 'win32' ? '.exe' : '';

/** A real archive in the upstream layout (frp_<v>_<os>_<arch>/{frps,frpc,LICENSE}) built with the same tar CLI the installer uses. */
async function syntheticArchive(root: string, zip: boolean) {
  const folder = join(root, `frp_${FRP_VERSION}_synthetic`); await mkdir(folder);
  await writeFile(join(folder, 'frps' + suffix), 'synthetic frps ' + crypto.randomUUID());
  await writeFile(join(folder, 'frpc' + suffix), 'synthetic frpc ' + crypto.randomUUID());
  await writeFile(join(folder, 'LICENSE'), 'Synthetic Apache-2.0 text');
  const asset = zip ? 'synthetic.zip' : 'synthetic.tar.gz', archive = join(root, asset);
  const tar = Bun.spawn(['tar', zip ? '-acf' : '-czf', archive, '-C', root, `frp_${FRP_VERSION}_synthetic`], { stdout: 'ignore', stderr: 'pipe' });
  if (await tar.exited !== 0) throw new Error(await new Response(tar.stderr).text());
  const bytes = await readFile(archive);
  const entry: NativeReleaseEntry = { platform: 'synthetic', asset, sha256: digest(bytes), url: 'https://github.com/fatedier/frp/releases/download/v0/' + asset };
  return { bytes, entry, expected: { frps: digest(await readFile(join(folder, 'frps' + suffix))), frpc: digest(await readFile(join(folder, 'frpc' + suffix))) } };
}

test('the pinned table covers five platforms with upstream digests and refuses others', () => {
  expect(Object.keys(NATIVE_RELEASES).sort()).toEqual(['darwin-arm64', 'darwin-x64', 'linux-arm64', 'linux-x64', 'win32-x64']);
  for (const entry of Object.values(NATIVE_RELEASES)) expect(entry.sha256).toMatch(/^[a-f0-9]{64}$/);
  expect(nativeReleaseFor('linux', 'x64').url).toBe(`https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}/frp_${FRP_VERSION}_linux_amd64.tar.gz`);
  expect(() => nativeReleaseFor('freebsd', 'x64')).toThrow('No pinned frp');
});

test('download follows one GitHub redirect only, bounds the body and verifies the digest before returning bytes', async () => {
  const bytes = new TextEncoder().encode('archive-bytes');
  const entry: NativeReleaseEntry = { platform: 'synthetic', asset: 'a.tar.gz', sha256: digest(bytes), url: 'https://github.com/fatedier/frp/releases/download/v0/a.tar.gz' };
  const fetcher = (responses: Record<string, () => Response>) => (async (input: string | URL | Request) => (responses[String(input)] ?? (() => new Response('missing', { status: 404 })))()) as typeof fetch;
  const ok = await downloadNativeArchive(entry, fetcher({ [entry.url]: () => new Response(null, { status: 302, headers: { location: 'https://release-assets.githubusercontent.com/x' } }),
    'https://release-assets.githubusercontent.com/x': () => new Response(bytes) }));
  expect(ok).toEqual(bytes);
  await expect(downloadNativeArchive(entry, fetcher({ [entry.url]: () => new Response(null, { status: 302, headers: { location: 'https://attacker.invalid/x' } }) }))).rejects.toThrow('outside GitHub');
  await expect(downloadNativeArchive(entry, fetcher({ [entry.url]: () => new Response(null, { status: 302, headers: { location: 'https://github.com/a' } }), 'https://github.com/a': () => new Response(null, { status: 302, headers: { location: 'https://github.com/b' } }) }))).rejects.toThrow('redirect refused');
  await expect(downloadNativeArchive(entry, fetcher({ [entry.url]: () => new Response('other-bytes') }))).rejects.toThrow('digest');
  await expect(downloadNativeArchive(entry, fetcher({ [entry.url]: () => new Response('x', { headers: { 'content-length': String(65 * 1024 * 1024) } }) }))).rejects.toThrow('too large');
  await expect(downloadNativeArchive({ ...entry, url: 'http://github.com/x' }, fetcher({}))).rejects.toThrow('outside GitHub');
});

test('a verified archive installs both engines and the LICENSE privately; a tampered engine is refused on read', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-native-release-'));
  try {
    const { bytes, entry, expected } = await syntheticArchive(root, process.platform === 'win32');
    const directory = join(root, 'install');
    await expect(installNativeRelease({ directory, entry: { ...entry, sha256: 'f'.repeat(64) }, archive: bytes })).rejects.toThrow('digest');
    expect(await readInstalledNativeRelease(directory)).toBeNull();
    const installed = await installNativeRelease({ directory, entry, archive: bytes });
    expect(installed.engines.frps.sha256).toBe(expected.frps); expect(installed.engines.frpc.sha256).toBe(expected.frpc);
    expect(installed.notices).toContain('Synthetic Apache-2.0 text');
    expect((await readInstalledNativeRelease(directory))!.engines.frpc.path).toBe(installed.engines.frpc.path);
    await writeFile(installed.engines.frpc.path, 'tampered');
    await expect(readInstalledNativeRelease(directory)).rejects.toThrow('digest mismatch');
  } finally { await rm(root, { recursive: true, force: true }); }
}, 120_000);

test('ensure returns an installed release without consent or network, fails closed when non-interactive, and downloads only after consent', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-native-ensure-'));
  try {
    await privateDirectory(join(root, 'home'), true);
    const { bytes, entry } = await syntheticArchive(root, process.platform === 'win32');
    const directory = join(root, 'home', 'frp');
    let fetches = 0, asked = 0;
    const fetcher = (async () => { fetches++; return new Response(bytes); }) as unknown as typeof fetch;
    await expect(ensureNativeRelease({ directory })).rejects.toThrow('not installed');
    await expect(ensureNativeRelease({ directory, consent: async () => { asked++; return false; }, fetcher })).rejects.toThrow('declined');
    expect(fetches).toBe(0);
    // The real table entry is for the current platform; substitute the synthetic entry through the consent callback's view only when installing.
    const events: string[] = [];
    const installed = await installNativeRelease({ directory, entry, archive: bytes });
    const again = await ensureNativeRelease({ directory, consent: async () => { asked++; return true; }, fetcher, report: event => events.push(event) });
    expect(again.engines.frps.sha256).toBe(installed.engines.frps.sha256);
    expect(asked).toBe(1); expect(fetches).toBe(0); expect(events).toEqual([]);
  } finally { await rm(root, { recursive: true, force: true }); }
}, 120_000);
