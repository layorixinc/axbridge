import { expect, test } from 'bun:test';
import { parseSetupCommand } from '../src/setup/launch';
test('default setup needs no config or secrets in arguments; source options are explicit', () => {
 expect(parseSetupCommand([])).toEqual({ openBrowser: true });
 expect(parseSetupCommand(['setup', '--no-open', '--directory', 'D:/private'])).toEqual({ openBrowser: false, directory: 'D:/private' });
 expect(() => parseSetupCommand(['setup', '--token', 'secret'])).toThrow();
 expect(() => parseSetupCommand(['setup', '--config'])).toThrow();
});
