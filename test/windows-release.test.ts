import { expect, test } from 'bun:test';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { readWindowsReleaseInputs, collectProductionNotices } from '../scripts/windows-release';

test('unapproved native archives are rejected before extracting or publishing executables', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-release-input-'));
  try {
    const archive = join(root, 'frp.zip'), notices = join(root, 'NOTICE');
    await writeFile(archive, 'unapproved native bytes'); await writeFile(notices, 'Synthetic notice');
    await expect(readWindowsReleaseInputs(archive, notices)).rejects.toThrow('digest');
    expect(await readFile(archive, 'utf8')).toBe('unapproved native bytes');
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('a missing production license cannot silently disappear from release notices', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-release-notices-'));
  try {
    await writeFile(join(root, 'package.json'), JSON.stringify({ name: 'test-root', version: '1.0.0' }));
    await expect(collectProductionNotices(root)).rejects.toThrow('license');
    await writeFile(join(root, 'LICENSE'), 'Synthetic test copyright and permission');
    expect(await collectProductionNotices(root)).toContain('Synthetic test copyright and permission');
  } finally { await rm(root, { recursive: true, force: true }); }
});
