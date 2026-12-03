/** Replaced only by the release builder; no environment/configuration can install assets here. */
export interface EmbeddedRelease {
  readonly version: string;
  readonly bunVersion: string;
  readonly frpVersion: string;
  readonly notices: string;
  readonly native: Readonly<Record<'frpc' | 'frps', { readonly path: string; readonly sha256: string }>>;
}
export const embeddedRelease: EmbeddedRelease | undefined = undefined;
