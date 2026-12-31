// Writes THIRD_PARTY_NOTICES.txt from the dependencies that are part of the shipped files.
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const licenseOf = (dir) => {
  const names = readdirSync(dir).filter((n) => /^(licen[cs]e|copying|unlicense)/i.test(n) && !/\.html$/i.test(n)).sort();
  // Where a choice is offered, the MIT text is used.
  const mit = names.filter((n) => /mit/i.test(n));
  return (mit.length ? mit : names).map((n) => readFileSync(path.join(dir, n), 'utf8').replace(/\r\n/g, '\n').trim()).join('\n\n');
};
// Published without a license file. The text comes from the project's own repository.
const project = (name) => (name.startsWith('oxc_') ? readFileSync(path.join(root, 'licenses/oxc.txt'), 'utf8').trim() : '');
const parts = [];
for (const name of ['@fontsource-variable/schibsted-grotesk', 'cytoscape', 'react', 'react-dom', 'scheduler']) {
  const dir = path.join(root, 'node_modules', name);
  const p = JSON.parse(readFileSync(path.join(dir, 'package.json'), 'utf8'));
  parts.push({ name, version: p.version, license: p.license, text: licenseOf(dir) });
}
const metadata = JSON.parse(execFileSync('cargo', ['metadata', '--format-version', '1', '--locked', '--offline', '--filter-platform', 'wasm32-unknown-unknown'], { cwd: root, maxBuffer: 1 << 28 }));
const packages = new Map(metadata.packages.map((p) => [p.id, p]));
const nodes = new Map(metadata.resolve.nodes.map((n) => [n.id, n]));
// Follows normal dependencies only. Build tools and tests are not shipped.
const seen = new Set();
const visit = (id) => { if (seen.has(id)) return; seen.add(id); for (const d of nodes.get(id).deps) if (d.dep_kinds.some((k) => k.kind === null)) visit(d.pkg); };
for (const p of metadata.packages) if (p.name === 'bg-wasm') visit(p.id);
for (const id of seen) {
  const p = packages.get(id);
  if (p.source === null) continue;
  parts.push({ name: p.name, version: p.version, license: p.license, text: licenseOf(path.dirname(p.manifest_path)) || project(p.name) });
}
parts.sort((a, b) => a.name.localeCompare(b.name, 'en') || a.version.localeCompare(b.version, 'en'));
const byText = new Map();
for (const p of parts) byText.set(p.text, [...(byText.get(p.text) ?? []), p]);
const out = ['BrowserGuard contains the following third-party software.', '', ...parts.map((p) => `${p.name} ${p.version} (${p.license})`)];
for (const [text, users] of byText) out.push('', '='.repeat(78), users.map((u) => `${u.name} ${u.version}`).join(', '), '='.repeat(78), '', text || 'The package contains no license file. Its declared license is listed above.');
const file = path.join(root, 'THIRD_PARTY_NOTICES.txt');
const result = `${out.join('\n')}\n`;
if (process.argv.includes('--check')) {
  if (!existsSync(file) || readFileSync(file, 'utf8') !== result) { console.error('THIRD_PARTY_NOTICES.txt is out of date. Run "npm run notices".'); process.exit(1); }
} else writeFileSync(file, result);
if (parts.some((p) => !p.text)) process.exitCode = 1;
console.log(`${parts.length} components, ${parts.filter((p) => !p.text).map((p) => p.name).join(', ') || 'none'} without a license file`);
