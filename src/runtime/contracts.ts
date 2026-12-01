export type NativeEngine = 'frps' | 'frpc' | 'cloudflared';

export interface NativeExecutable {
  readonly engine: NativeEngine;
  readonly path: string;
  readonly version: string;
  readonly sha256: string;
}

export interface NativeAssets {
  /** Verify the pinned digest, protected extraction and notices before returning a path. */
  resolve(engine: NativeEngine): Promise<NativeExecutable>;
}

export interface ProcessExit {
  readonly code: number | null;
  readonly signal: string | null;
}

export interface ManagedProcess {
  /** Local engine probe only, not public reachability or connector authorization. */
  readonly ready: Promise<void>;
  readonly exited: Promise<ProcessExit>;
  /** Resolve only when this owned process tree has exited; never stop unrelated services. */
  stop(graceMs: number): Promise<void>;
}

export interface ProcessSupervisor {
  /** Internal engine-adapter input; never expose executable arguments through the wire API. */
  start(
    executable: NativeExecutable, args: readonly string[],
    readiness: (signal: AbortSignal) => Promise<void>, signal: AbortSignal,
    /** Only trusted generated private config/token paths; Windows helper removes them after child exit. */
    artifacts?: readonly string[],
  ): Promise<ManagedProcess>;
}
