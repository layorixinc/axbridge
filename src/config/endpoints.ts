/** URL policy shared by role configuration, without loading another role's schema. */
export function isPublicOrigin(value: string): boolean {
  try {
    const url = new URL(value);
    return url.origin === value && !url.username && !url.password
      && (url.protocol === 'https:' || (url.protocol === 'http:'
        && ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname)));
  } catch { return false; }
}

export function isLocalEndpoint(value: string): boolean {
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol)
      && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
      && Boolean(url.port) && !url.username && !url.password && !url.search && !url.hash;
  } catch { return false; }
}
