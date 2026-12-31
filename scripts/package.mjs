// Creates the release archives. The same files always give the same bytes.
process.env.TZ = 'UTC'; // ZIP stores local time
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { unzipSync, zipSync } from 'fflate';
import { VERSION } from './manifest.mjs';
import { verifyDirectory } from './verify-dist.mjs';

const root = path.resolve(import.meta.dirname, '..');

/** Packs a verified directory, unpacks the result again and verifies that as well. */
export function pack(dir, target) {
  const check = (where) => { const { problems } = verifyDirectory(where, target); if (problems.length) throw new Error(`${target}: ${problems.join('; ')}`); };
  check(dir);
  const names = readdirSync(dir, { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => path.relative(dir, path.join(f.parentPath, f.name)).split(path.sep).join('/')).sort();
  const archive = zipSync(Object.fromEntries(names.map((n) => [n, new Uint8Array(readFileSync(path.join(dir, n)))])), { level: 9, mtime: new Date('2020-01-01T00:00:00Z'), os: 3, attrs: 0o644 << 16 });
  const copy = mkdtempSync(path.join(tmpdir(), 'browserguard-verify-'));
  try {
    for (const [name, bytes] of Object.entries(unzipSync(archive))) { const p = path.join(copy, name); mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, bytes); }
    check(copy);
  } finally { rmSync(copy, { recursive: true, force: true }); }
  return archive;
}

if (process.argv[1] === import.meta.filename) {
  const out = path.join(root, 'release');
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out);
  const sums = [];
  for (const [target, name] of [['chromium', `browserguard-${VERSION}-chromium.zip`], ['firefox', `browserguard-${VERSION}-firefox-unsigned.xpi`]]) {
    const bytes = pack(path.join(root, 'dist', target), target);
    writeFileSync(path.join(out, name), bytes);
    sums.push(`${createHash('sha256').update(bytes).digest('hex')}  ${name}`);
  }
  writeFileSync(path.join(out, 'SHA256SUMS'), `${sums.join('\n')}\n`);
  console.log(sums.join('\n'));
}
