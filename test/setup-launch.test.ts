import { expect, test } from 'bun:test';
import { parseSetupCommand } from '../src/setup/launch';
test('default setup needs no config or secrets in arguments; source options are explicit', () => {
 expect(parseSetupCommand([])).toEqual({ openBrowser: true });
 expect(parseSetupCommand(['setup', '--no-open', '--directory', 'D:/private'])).toEqual({ openBrowser: false, directory: 'D:/private' });
 expect(() => parseSetupCommand(['setup', '--token', 'secret'])).toThrow();
 expect(() => parseSetupCommand(['setup', '--config'])).toThrow();
});

test('private defaults live under the user profile .axbridge directory', async () => {
 const { axbridgeHome, defaultSetupDirectory } = await import('../src/config/home');
 const { parseCommandLine } = await import('../src/cli');
 const previous = { USERPROFILE: process.env.USERPROFILE, HOME: process.env.HOME };
 try {
  process.env.USERPROFILE = 'D:\\Users\\Synthetic'; process.env.HOME = '/home/synthetic';
  expect(axbridgeHome()).toBe(process.platform === 'win32' ? 'D:\\Users\\Synthetic\\.axbridge' : '/home/synthetic/.axbridge');
  expect(defaultSetupDirectory()).toBe(axbridgeHome() + (process.platform === 'win32' ? '\\setup' : '/setup'));
  expect(parseCommandLine(['host'])).toMatchObject({ role: 'host', configPath: axbridgeHome() + (process.platform === 'win32' ? '\\host.json' : '/host.json') });
  expect(parseCommandLine(['connector'])).toMatchObject({ role: 'connector', configPath: axbridgeHome() + (process.platform === 'win32' ? '\\connector.json' : '/connector.json') });
  expect(parseCommandLine(['host', '--config', 'X:\\other.json']).configPath).toBe('X:\\other.json');
  delete process.env.USERPROFILE; delete process.env.HOME;
  expect(() => axbridgeHome()).toThrow();
 } finally { process.env.USERPROFILE = previous.USERPROFILE; process.env.HOME = previous.HOME; }
});
