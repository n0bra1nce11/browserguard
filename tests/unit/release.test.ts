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
const problems = () => verifyDirectory(dir, 'chromium').problems.join('\n');

describe.skipIf(!existsSync(built))('release files', () => {
  it('accepts the build and packs it the same way every time', () => {
    expect(problems()).toBe('');
    const a = pack(dir, 'chromium'); const b = pack(dir, 'chromium');
    expect(Buffer.compare(Buffer.from(a), Buffer.from(b))).toBe(0);
    expect(Object.keys(unzipSync(a))).toContain('THIRD_PARTY_NOTICES.txt');
  });
  it.each<[string, () => void, RegExp]>([
    ['an extra file', () => { writeFileSync(path.join(dir, 'notes.md'), 'x'); }, /unexpected file/],
    ['a missing worker', () => { rmSync(path.join(dir, 'engine-worker.js')); }, /missing file/],
    ['eval', () => { writeFileSync(path.join(dir, 'popup.js'), 'eval("1")'); }, /eval/],
    ['an indirect Function', () => { writeFileSync(path.join(dir, 'popup.js'), 'var f=Function;f("return 1")()'); }, /Function/],
    ['extension control', () => { writeFileSync(path.join(dir, 'popup.js'), 'x.management.setEnabled("a",false)'); }, /control/],
    ['a remote script', () => { writeFileSync(path.join(dir, 'popup.html'), '<script src="https://a.example/x.js"></script>'); }, /remote/],
    ['a new permission', () => { const p = path.join(dir, 'manifest.json'); const m = JSON.parse(readFileSync(p, 'utf8')) as { permissions: string[] }; m.permissions.push('tabs'); writeFileSync(p, JSON.stringify(m)); }, /permissions differ/],
  ])('rejects %s', (_name, spoil, reason) => { spoil(); expect(problems()).toMatch(reason); expect(() => pack(dir, 'chromium')).toThrow(); });
});
