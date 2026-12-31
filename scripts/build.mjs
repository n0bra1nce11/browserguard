// Builds both browser targets into dist/<target>. Output is deterministic.
import { build } from 'esbuild';
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { manifestFor, marker } from './manifest.mjs';

const root = path.resolve(import.meta.dirname, '..');
const wasm = path.join(root, 'dist', 'wasm');
if (!existsSync(path.join(wasm, 'engine_bg.wasm'))) throw new Error('Run "npm run wasm" first.');

// Cytoscape bundles a helper that falls back to the Function constructor to find the global
// object. The content security policy would block it, so the build replaces it.
const noFunctionConstructor = {
  name: 'no-function-constructor',
  setup: (b) => {
    b.onLoad({ filter: /cytoscape\.esm\.mjs$/ }, ({ path: file }) => {
      const source = readFileSync(file, 'utf8');
      const contents = source.replaceAll("Function('return this')()", 'globalThis');
      if (contents === source) throw new Error('Cytoscape changed. Check scripts/build.mjs.');
      return { contents, loader: 'js' };
    });
  },
};

for (const target of ['chromium', 'firefox']) {
  const out = path.join(root, 'dist', target);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(path.join(out, 'icons'), { recursive: true });
  await build({
    absWorkingDir: root,
    entryPoints: {
      background: 'src/background/main.ts',
      'engine-worker': 'src/engine/worker.ts',
      popup: 'src/ui/popup/main.tsx',
      dashboard: 'src/ui/dashboard/main.tsx',
    },
    outdir: out, bundle: true, format: 'iife', target: ['chrome130', 'firefox140'], jsx: 'automatic', minify: true, legalComments: 'linked',
    charset: 'utf8', logLevel: 'warning', logOverride: { 'empty-import-meta': 'silent' },
    alias: { '#engine-wasm': path.join(wasm, 'engine.js') },
    plugins: [noFunctionConstructor],
    banner: { js: marker(target) },
    define: { __TARGET__: JSON.stringify(target), 'process.env.NODE_ENV': '"production"' },
  });
  await build({ absWorkingDir: root, entryPoints: { popup: 'src/ui/popup/popup.css', dashboard: 'src/ui/dashboard/dashboard.css' }, outdir: out, bundle: true, minify: true, logLevel: 'warning', loader: { '.woff2': 'file' }, assetNames: 'fonts/[name]' });
  copyFileSync(path.join(wasm, 'engine_bg.wasm'), path.join(out, 'engine.wasm'));
  for (const f of ['LICENSE', 'THIRD_PARTY_NOTICES.txt']) copyFileSync(path.join(root, f), path.join(out, f));
  for (const f of readdirSync(path.join(root, 'static'))) if (f.endsWith('.html')) copyFileSync(path.join(root, 'static', f), path.join(out, f));
  for (const f of readdirSync(path.join(root, 'static/icons'))) if (f.endsWith('.png')) copyFileSync(path.join(root, 'static/icons', f), path.join(out, 'icons', f));
  writeFileSync(path.join(out, 'manifest.json'), `${JSON.stringify(manifestFor(target), null, 2)}\n`);
}
