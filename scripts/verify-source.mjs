// Source rules that compilers and linters do not cover.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const files = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard'], { cwd: root, encoding: 'utf8' }).split('\n').filter(Boolean);
const rules = [
  { files: /^crates\/.*\.rs$/, pattern: /\bunsafe\s*(\{|fn\b|impl\b|extern\b|trait\b)|\bunsafe\s*\(/, reason: 'hand-written unsafe Rust' },
  { files: /^src\/.*\.tsx?$/, pattern: /dangerouslySetInnerHTML|\.innerHTML|\.outerHTML|insertAdjacentHTML|document\.write/, reason: 'raw HTML sink' },
  { files: /^src\/(?!platform\/).*\.tsx?$/, pattern: /(?<![.\w'"`])(chrome|browser)\.\w+/, reason: 'browser API used outside src/platform' },
  { files: /^src\/.*\.tsx?$/, pattern: /https?:\/\/(?!www\.w3\.org)/, reason: 'remote URL in application code' },
  { files: /.*/, name: /(BROWSERGUARD_|HANDOVER|MASTER_PROMPT|THREAT_MODEL|CLAUDE\.md|AGENTS\.md)/i, reason: 'private planning document' },
];
const problems = [];
for (const file of files) {
  for (const rule of rules) {
    if (!rule.files.test(file)) continue;
    if (rule.name) { if (rule.name.test(file)) problems.push(`${file}: ${rule.reason}`); continue; }
    readFileSync(path.join(root, file), 'utf8').split('\n').forEach((line, i) => {
      if (rule.pattern.test(line) && !/^\s*(\/\/|\*|\/\*)/.test(line)) problems.push(`${file}:${i + 1}: ${rule.reason}`);
    });
  }
}
for (const p of problems) console.error(p);
console.log(`${files.length} files checked, ${problems.length} problem(s)`);
if (problems.length) process.exit(1);
