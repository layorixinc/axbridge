import { isAbsolute, join } from 'node:path';

/** Owner-private root: `%USERPROFILE%\.axbridge` on Windows, `$HOME/.axbridge` elsewhere. Never a shared or machine-wide location. */
export function axbridgeHome(): string {
  const profile = process.platform === 'win32' ? process.env.USERPROFILE : process.env.HOME;
  if (!profile || !isAbsolute(profile) || profile.includes('\0')) throw new Error('User profile directory unavailable; pass an explicit private path');
  return join(profile, '.axbridge');
}
export const defaultHostConfig = () => join(axbridgeHome(), 'host.json');
export const defaultConnectorConfig = () => join(axbridgeHome(), 'connector.json');
export const defaultSetupDirectory = () => join(axbridgeHome(), 'setup');
