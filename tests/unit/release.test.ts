import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { unzipSync } from 'fflate';
import { pack } from '../../scripts/package.mjs';
import { verifyDirectory } from '../../scripts/verify-dist.mjs';

const built = path.resolve('dist/chromium');
let dir = '';
beforeEach(() => { dir = mkdtempSync(path.join(tmpdir(), 'browserguard-release-')); cpSync(built, dir, { recursive: true }); });
afterEach(() => { rmSync(dir, { recursive: true, force: true }); });
const spoilScript = (code: string) => { const p = path.join(dir, 'popup.js'); writeFileSync(p, `${readFileSync(p, 'utf8')}\n${code}`); };
const problems = () => verifyDirectory(dir, 'chromium').problems.join('\n');

describe.skipIf(!existsSync(built))('release files', () => {
  it('accepts the build and packs it the same way every time', () => {
    expect(problems()).toBe('');
    const a = pack(dir, 'chromium'); const b = pack(dir, 'chromium');
    expect(Buffer.compare(Buffer.from(a), Buffer.from(b))).toBe(0);
    expect(Object.keys(unzipSync(a))).toContain('THIRD_PARTY_NOTICES.txt');
  });
  it('ships the typeface itself, so that no page has to load one', () => {
    for (const css of ['popup.css', 'dashboard.css']) {
      const fonts = [...readFileSync(path.join(dir, css), 'utf8').matchAll(/url\(["']?([^"')]+\.woff2)["']?\)/g)].map((m) => m[1] ?? '');
      expect(fonts.length).toBeGreaterThan(0);
      for (const f of fonts) expect(existsSync(path.join(dir, f)), f).toBe(true);
    }
    expect(readFileSync(path.join(dir, 'THIRD_PARTY_NOTICES.txt'), 'utf8')).toContain('schibsted-grotesk');
  });
  it.each<[string, () => void, RegExp]>([
    ['an extra file', () => { writeFileSync(path.join(dir, 'notes.md'), 'x'); }, /unexpected file/],
    ['a missing worker', () => { rmSync(path.join(dir, 'engine-worker.js')); }, /missing file/],
    ['eval', () => { writeFileSync(path.join(dir, 'popup.js'), 'eval("1")'); }, /eval/],
    ['an indirect Function', () => { writeFileSync(path.join(dir, 'popup.js'), 'var f=Function;f("return 1")()'); }, /Function/],
    ['extension control', () => { writeFileSync(path.join(dir, 'popup.js'), 'x.management.setEnabled("a",false)'); }, /control/],
    ['a remote script', () => { writeFileSync(path.join(dir, 'popup.html'), '<script src="https://a.example/x.js"></script>'); }, /remote/],
    ['an empty background script', () => { writeFileSync(path.join(dir, 'background.js'), ''); }, /not a chromium build/],
    ['a script of the other browser', () => { cpSync(path.resolve('dist/firefox/background.js'), path.join(dir, 'background.js')); }, /not a chromium build/],
    ['an indirect eval', () => { spoilScript('(0,eval)("1")'); }, /eval/],
    ['a renamed eval', () => { spoilScript('const e=eval;e("1")'); }, /eval/],
    ['a request to a website', () => { spoilScript('fetch("https://a.example/x")'); }, /address/],
    ['a browser function through another name', () => { spoilScript('const a=globalThis.chrome;a.scripting.executeScript({})'); }, /undeclared browser API/],
    ['a remote style', () => { writeFileSync(path.join(dir, 'popup.css'), 'body{background:url(https://a.example/x.png)}'); }, /remote/],
    ['an imported style', () => { writeFileSync(path.join(dir, 'popup.css'), '@import "//a.example/x.css";'); }, /remote/],
    ['another background file', () => { const p = path.join(dir, 'manifest.json'); const m = JSON.parse(readFileSync(p, 'utf8')) as { background: object }; m.background = { service_worker: 'popup.js' }; writeFileSync(p, JSON.stringify(m)); }, /manifest differs/],
    ['a new permission', () => { const p = path.join(dir, 'manifest.json'); const m = JSON.parse(readFileSync(p, 'utf8')) as { permissions: string[] }; m.permissions.push('tabs'); writeFileSync(p, JSON.stringify(m)); }, /permissions differ/],
  ])('rejects %s', (_name, spoil, reason) => { spoil(); expect(problems()).toMatch(reason); expect(() => pack(dir, 'chromium')).toThrow(); });
});
