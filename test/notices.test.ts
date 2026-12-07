import { expect, test } from 'bun:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { collectProductionNotices } from '../src/runtime/notices';

test('a missing production license cannot silently disappear from the notices', async () => {
  const root = await mkdtemp(join(tmpdir(), 'axbridge-release-notices-'));
  try {
    await writeFile(join(root, 'package.json'), JSON.stringify({ name: 'test-root', version: '1.0.0' }));
    await expect(collectProductionNotices(root)).rejects.toThrow('license');
    await writeFile(join(root, 'LICENSE'), 'Synthetic test copyright and permission');
    expect(await collectProductionNotices(root)).toContain('Synthetic test copyright and permission');
  } finally { await rm(root, { recursive: true, force: true }); }
});
