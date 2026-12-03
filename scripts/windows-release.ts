import { readFile, readdir, realpath, stat } from 'node:fs/promises';
import { dirname, join, parse, resolve } from 'node:path';
import { digest } from '../src/runtime/assets';

export const WINDOWS_RELEASE = Object.freeze({ bun: '1.4.2', frp: '0.72.0',
  archiveSha256: '5197c1b69564089cdc229fc1260a0e25db1e722b1b7db45fe1542c3c43edf9ae' });

export async function readWindowsReleaseInputs(archive: string, noticeFile: string) {
  if ((await stat(archive)).size > 128 * 1024 * 1024) throw new Error('Native archive too large');
  const bytes = await readFile(archive);
  if (digest(bytes) !== WINDOWS_RELEASE.archiveSha256) throw new Error('Unapproved native archive digest');
  if ((await stat(noticeFile)).size > 16 * 1024 * 1024) throw new Error('Release notices too large');
  const notices = await readFile(noticeFile, 'utf8');
  if (!notices.trim()) throw new Error('Reviewed runtime and native notices required');
  return { bytes, notices };
}

/** Collect installed production/available-peer licenses; missing required text blocks a build. */
export async function collectProductionNotices(root: string): Promise<string> {
  root = await realpath(resolve(root));
  const pending = [root], visited = new Set<string>(), sections: string[] = [];
  while (pending.length) {
    const directory = await realpath(pending.pop()!);
    if (visited.has(directory)) continue;
    visited.add(directory);
    const pkg = JSON.parse(await readFile(join(directory, 'package.json'), 'utf8'));
    if (typeof pkg.name !== 'string' || typeof pkg.version !== 'string') throw new Error('Invalid production package metadata');
    if (!(directory === root && pkg.private === true)) {
      const names = (await readdir(directory, { withFileTypes: true })).filter(entry => entry.isFile()
        && /^(licen[sc]e|copying|copyright|notice|authors)(\.|$)/i.test(entry.name)).map(entry => entry.name).sort();
      if (!names.length) throw new Error('Missing production license: ' + pkg.name);
      const texts = await Promise.all(names.map(async name => `${name}\n${await readFile(join(directory, name), 'utf8')}`));
      if (texts.some(text => !text.slice(text.indexOf('\n') + 1).trim())) throw new Error('Empty production license: ' + pkg.name);
      sections.push(`${pkg.name}@${pkg.version}\n${texts.join('\n\n')}`);
    }
    for (const name of new Set([...Object.keys(pkg.dependencies ?? {}), ...Object.keys(pkg.optionalDependencies ?? {}), ...Object.keys(pkg.peerDependencies ?? {})])) {
      let entry: string;
      try { entry = Bun.resolveSync(name, directory); }
      catch (error) { if (Object.hasOwn(pkg.dependencies ?? {}, name)) throw error; else continue; }
      let current = dirname(entry), found = false;
      while (current !== parse(current).root) {
        try {
          const candidate = JSON.parse(await readFile(join(current, 'package.json'), 'utf8'));
          if (candidate.name === name) { pending.push(current); found = true; break; }
        } catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
        current = dirname(current);
      }
      if (!found) throw new Error('Production package license location unavailable: ' + name);
    }
  }
  return sections.sort().join('\n\n========================================\n\n');
}
