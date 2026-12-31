// Checks the built (or unpacked release) files, not the sources they came from.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { manifestProblems, marker } from './manifest.mjs';

const root = path.resolve(import.meta.dirname, '..');
const EXPECTED_FILES = new Set([
  'LICENSE', 'manifest.json', 'background.js', 'engine-worker.js', 'popup.js', 'dashboard.js', 'popup.html', 'dashboard.html', 'popup.css', 'dashboard.css', 'engine.wasm',
  'popup.js.LEGAL.txt', 'dashboard.js.LEGAL.txt', 'THIRD_PARTY_NOTICES.txt',
  'icons/icon-16.png', 'icons/icon-32.png', 'icons/icon-48.png', 'icons/icon-128.png',
  'fonts/schibsted-grotesk-latin-wght-normal.woff2', 'fonts/schibsted-grotesk-latin-ext-wght-normal.woff2',
]);
// [pattern, reason] applied to every shipped script.
const FORBIDDEN = [
  [/\beval\s*[(,;)\]}]/, 'eval'],
  [/\bnew\s+Function\b|[^\w.$]Function\s*\(\s*["'`]|[=(,:?]\s*Function\s*[;,)]/, 'Function constructor'],
  [/\bimportScripts\b/, 'importScripts'],
  [/\bXMLHttpRequest\b|\bWebSocket\b|\bsendBeacon\b|\bEventSource\b/, 'network primitive'],
  [/\.(setEnabled|uninstall|uninstallSelf|launchApp|installReplacementWebApp)\b/, 'extension control API'],
  [/\b(chrome|browser)\.(cookies|history|tabs|scripting|webRequest|debugger|downloads|proxy|privacy|nativeMessaging)\b/, 'undeclared browser API'],
  [/\b(onMessageExternal|onConnectExternal|connectNative|sendNativeMessage)\b/, 'external messaging'],
  [/\.(scripting|webRequest|webRequestBlocking|debugger|browsingData|declarativeNetRequest|contentSettings|pageCapture|tabCapture|desktopCapture)\b/, 'undeclared browser API'],
  [/(https?|wss?):\/\/(?!www\.w3\.org\/|react\.dev\/)/, 'unexpected address'],
  [/sourceMappingURL/, 'source map reference'],
];

export function verifyDirectory(dir, target) {
  const problems = [];
  const files = readdirSync(dir, { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => path.relative(dir, path.join(f.parentPath, f.name)));
  for (const f of files) if (!EXPECTED_FILES.has(f)) problems.push(`unexpected file: ${f}`);
  for (const f of [...EXPECTED_FILES].filter((name) => !name.endsWith('.LEGAL.txt'))) if (!files.includes(f)) problems.push(`missing file: ${f}`);
  problems.push(...manifestProblems(JSON.parse(readFileSync(path.join(dir, 'manifest.json'), 'utf8')), target));
  for (const f of files) {
    const bytes = readFileSync(path.join(dir, f));
    if (/\/home\/(?!\/)[a-z]/.test(bytes.toString('latin1')) && !f.endsWith('.txt')) problems.push(`${f}: contains a local path`);
    if (f.endsWith('.js')) {
      const text = bytes.toString('utf8');
      if (!text.startsWith(marker(target)) || text.length < 1000) problems.push(`${f}: not a ${target} build`);
      for (const [pattern, reason] of FORBIDDEN) if (pattern.test(text)) problems.push(`${f}: ${reason}`);
    }
    if (f.endsWith('.html')) {
      const text = bytes.toString('utf8');
      if (/<script(?![^>]*\ssrc=)[^>]*>/i.test(text) || /\son\w+\s*=/i.test(text) || /(src|href)="(https?:)?\/\//i.test(text)) problems.push(`${f}: inline or remote content`);
    }
    if (f.endsWith('.css') && /@import|url\(\s*["']?\s*(?!data:)[a-z]*:?\/\//i.test(bytes.toString('utf8'))) problems.push(`${f}: remote style`);
    if (f.endsWith('.wasm')) {
      const imports = WebAssembly.Module.imports(new WebAssembly.Module(bytes)).map((i) => i.name);
      const bad = imports.filter((n) => !/^__wb(g|indgen)_/.test(n));
      if (bad.length) problems.push(`${f}: unexpected WebAssembly imports ${bad}`);
    }
  }
  return { problems, bytes: files.reduce((n, f) => n + statSync(path.join(dir, f)).size, 0), files: files.length };
}

if (process.argv[1] === import.meta.filename) {
  let failed = false;
  for (const target of ['chromium', 'firefox']) {
    const r = verifyDirectory(path.join(root, 'dist', target), target);
    console.log(`${target}: ${r.files} files, ${r.bytes} bytes, ${r.problems.length} problem(s)`);
    for (const p of r.problems) { failed = true; console.error(`  ${p}`); }
  }
  if (failed) process.exit(1);
}
