import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
if (args.length !== 2 || args[0] !== '--outfile' || !args[1]) throw new Error('Expected --outfile <executable path>');
const entry = (relative: string) => fileURLToPath(new URL(relative, import.meta.url));
// Build the same KDF worker in isolation. A code constant avoids compiled worker virtual-path ambiguity.
// No secrets or runtime-provided source are included in either build.
const worker = await Bun.build({ entrypoints: [entry('../src/secrets/vault-key-worker.ts')], target: 'bun', format: 'cjs' });
if (!worker.success || worker.outputs.length !== 1) throw new Error('Secret worker build failed');
const source = await worker.outputs[0]!.text();
if (!source.length) throw new Error('Secret worker build produced no code');
const executable = await Bun.build({ entrypoints: [entry('./verify-better-auth.ts')], target: 'bun',
  define: { AXBRIDGE_VAULT_WORKER_SOURCE: JSON.stringify(source) },
  compile: { outfile: resolve(args[1]), autoloadDotenv: false, autoloadBunfig: false } });
if (!executable.success) throw new Error('Identity proof build failed');
console.log(JSON.stringify({ test: 'standalone-identity-proof-build', passed: true, outfile: resolve(args[1]) }));
