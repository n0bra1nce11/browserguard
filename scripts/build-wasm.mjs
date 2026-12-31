// Compiles the Rust engine to WebAssembly and generates its loader.
import { execFileSync } from 'node:child_process';
import { mkdirSync, rmSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const cargoHome = process.env.CARGO_HOME ?? path.join(homedir(), '.cargo');
const target = 'wasm32-unknown-unknown';
const out = path.join(root, 'dist', 'wasm');

// Path remapping keeps builds reproducible and local paths out of the binary.
const flags = [
  `--remap-path-prefix=${cargoHome}=/cargo`,
  `--remap-path-prefix=${root}=/browserguard`,
  `--remap-path-prefix=${homedir()}=/home`,
  '-Clink-arg=-zstack-size=4194304',
  '-Clink-arg=--max-memory=536870912',
];
execFileSync('cargo', ['build', '--release', '--locked', '-p', 'bg-wasm', '--target', target], {
  cwd: root,
  stdio: 'inherit',
  env: { ...process.env, CARGO_ENCODED_RUSTFLAGS: flags.join('\x1f') },
});
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
execFileSync(
  'wasm-bindgen',
  [path.join(root, 'target', target, 'release', 'bg_wasm.wasm'), '--target', 'web', '--no-typescript', '--remove-name-section', '--remove-producers-section', '--out-dir', out, '--out-name', 'engine'],
  { stdio: 'inherit' },
);
console.log(`engine_bg.wasm: ${statSync(path.join(out, 'engine_bg.wasm')).size} bytes`);
