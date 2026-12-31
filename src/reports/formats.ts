import type { AccessCatalogue } from '../shared/access.ts';
import type { Change } from '../shared/types.ts';
import { CHANGE, CONFIDENCE, EVIDENCE, NATURE, NO_PROOF, REOPENED, REVIEW, SEVERITY } from '../shared/words.ts';
import { type Assessment, generalizeHost } from './assessment.ts';

const iso = (at: number | null): string => (at === null ? 'never' : new Date(at).toISOString().replace('T', ' ').slice(0, 16) + ' UTC');
const listed = (v: string[] | null): string => (v === null ? 'not reported' : v.length === 0 ? 'none' : v.join(', '));

export const escapeHtml = (v: string): string => v.replace(/[&<>"'`]/g, (c) => `&#${c.charCodeAt(0)};`);
/** Backslash-escapes Markdown punctuation. `<` and `&` become entities so no HTML can start. */
export const escapeMarkdown = (v: string): string => v.replace(/[\r\n]+/g, ' ').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/[\\`*_{}[\]()#+!|>~-]/g, '\\$&').replace(/:\/\//g, ':\u200b//');
/** Spreadsheets run cells that start with these characters as formulas. A leading apostrophe stops that. */
export function csvCell(value: string): string {
  const risky = /^[\s\u00a0]*[=+\-@|%\uff1d\uff0b\uff0d\uff20]/u.test(value) || /^[\t\r\n]/.test(value);
  return `"${risky ? "'" : ''}${value.replace(/"/g, '""')}"`;
}

export function extensionsCsv(a: Assessment): string {
  const rows = [['Item', 'Name', 'Version', 'Enabled', 'Type', 'Installation', 'Reported permissions', 'Reported site access', 'Note']];
  for (const e of a.extensions) rows.push([e.ref, e.name, e.version, e.enabled ? 'yes' : 'no', e.type, e.installType ?? 'not reported', listed(e.permissions), listed(e.hostPermissions), e.note]);
  return `\ufeff${rows.map((r) => r.map(csvCell).join(',')).join('\r\n')}\r\n`;
}

const standing = (f: Assessment['findings'][number]): string => `${REVIEW[f.status]}${f.reopened ? ` (${REOPENED[f.reopened]})` : f.status === 'accepted_risk' && f.acceptedUntil !== null ? ` until ${iso(f.acceptedUntil)}` : ''}`;
type Row = Assessment['changes'][number];
const period = (c: Row): string => (c.notBefore === null ? `before ${iso(c.at)}` : `${iso(c.notBefore)} to ${iso(c.at)}`);
const deltas = (c: Row): string => [...c.addedPermissions, ...c.addedHosts].map((p) => `+ ${p}`).concat([...c.removedPermissions, ...c.removedHosts].map((p) => `- ${p}`)).join(', ');

const hidden = (a: Assessment): string => {
  const parts = [!a.includes.hosts && 'site names', !a.includes.identifiers && 'extension identifiers', !a.includes.notes && 'your notes'].filter((x): x is string => typeof x === 'string');
  return parts.length ? `Left out of this report: ${parts.join(', ')}.` : 'This report includes site names, identifiers and notes.';
};

export function toMarkdown(a: Assessment): string {
  const m = escapeMarkdown;
  const out = ['# BrowserGuard assessment', '', `- Created: ${iso(a.createdAt)}`, `- Extension list from: ${iso(a.collectedAt)}`, `- Browser: ${a.browser ? m(`${a.browser.name} ${a.browser.version}`) : 'not collected'}`, `- Items: ${a.extensions.length}`, `- Active findings: ${a.findings.length}`, '', NO_PROOF, '', hidden(a), '', '## Limits of this assessment', ''];
  for (const l of a.limitations) out.push(`- ${m(l.detail)}`);
  for (const g of a.gaps) out.push(`- Not watched from ${iso(g.from)} to ${g.to === null ? 'now' : iso(g.to)}.`);
  out.push('', '## Findings', '');
  if (a.findings.length === 0) out.push('No active findings.', '');
  for (const f of a.findings) {
    out.push(`### ${m(f.title)}: ${m(f.subject)}`, '', `${SEVERITY[f.severity]}. ${NATURE[f.nature][0]}. ${CONFIDENCE[f.confidence]}. Review status: ${standing(f)}.${f.exception ? ' Covered by a policy exception.' : ''}`, '', m(f.explanation), '');
    for (const e of f.evidence) out.push(`- ${EVIDENCE[e.kind][0]}: ${m(e.statement)}${e.location ? ` (${m(e.location)})` : ''}`);
    for (const l of f.limitations) out.push(`- Limit: ${m(l)}`);
    out.push('', `Recommended: ${m(f.recommendation)}`, '');
    if (f.reason) out.push(`Reason given: ${m(f.reason)}`, '');
    if (f.note) out.push(`Note: ${m(f.note)}`, '');
  }
  out.push('## Extensions', '', '| Name | Version | State | Permissions | Site access | Note |', '|---|---|---|---|---|---|');
  for (const e of a.extensions) out.push(`| ${m(e.name)} | ${m(e.version)} | ${e.enabled ? 'on' : 'off'} | ${m(listed(e.permissions))} | ${m(listed(e.hostPermissions))} | ${m(e.note)} |`);
  out.push('', '## Changes', '');
  if (a.changes.length === 0) out.push('No recorded changes.');
  for (const c of a.changes) out.push(`- ${CHANGE[c.kind]}: ${m(c.name)} (${m(period(c))}). ${m([c.statement, deltas(c)].filter(Boolean).join(' '))}`);
  return `${out.join('\n')}\n`;
}

const STYLE = 'body{font:16px/1.55 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1.25rem;color:#1c2126;background:#fff}h1{font-size:1.75rem}h2{margin-top:2.5rem;border-bottom:1px solid #d8dcdf;padding-bottom:.3rem}article{border-top:1px solid #d8dcdf;padding:.75rem 0;break-inside:avoid}h3{margin:.25rem 0}table{border-collapse:collapse;width:100%;font-size:.875rem}th,td{text-align:left;vertical-align:top;border-bottom:1px solid #d8dcdf;padding:.4rem;overflow-wrap:anywhere}.meta{color:#565f68;font-size:.9rem}.note{background:#f4f5f6;padding:.75rem 1rem}';

export function toHtml(a: Assessment): string {
  const h = escapeHtml;
  const findings = a.findings.map((f) => `<article><h3>${h(f.title)}: ${h(f.subject)}</h3><p class="meta">${SEVERITY[f.severity]} · ${NATURE[f.nature][0]} · ${CONFIDENCE[f.confidence]} · ${standing(f)}${f.exception ? ' · Policy exception' : ''} · ${h(f.id)}</p><p>${h(f.explanation)}</p><ul>${f.evidence.map((e) => `<li><strong>${EVIDENCE[e.kind][0]}:</strong> ${h(e.statement)}${e.location ? ` <span class="meta">${h(e.location)}</span>` : ''}</li>`).join('')}${f.limitations.map((l) => `<li><strong>Limit:</strong> ${h(l)}</li>`).join('')}</ul><p><strong>Recommended:</strong> ${h(f.recommendation)}</p>${f.reason ? `<p><strong>Reason given:</strong> ${h(f.reason)}</p>` : ''}${f.note ? `<p><strong>Note:</strong> ${h(f.note)}</p>` : ''}</article>`).join('');
  const rows = a.extensions.map((e) => `<tr><td>${h(e.name)}</td><td>${h(e.version)}</td><td>${e.enabled ? 'On' : 'Off'}</td><td>${h(listed(e.permissions))}</td><td>${h(listed(e.hostPermissions))}</td><td>${h(e.note)}</td></tr>`).join('');
  const changes = a.changes.map((c) => `<tr><td>${iso(c.at)}</td><td>${h(c.name)}</td><td>${CHANGE[c.kind]}</td><td>${h(`${c.statement} ${deltas(c)}`)}</td></tr>`).join('');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><meta name="viewport" content="width=device-width, initial-scale=1"><title>BrowserGuard assessment</title><style>${STYLE}</style></head><body>
<h1>BrowserGuard assessment</h1>
<p class="meta">Created ${iso(a.createdAt)}. Extension list from ${iso(a.collectedAt)}. ${a.browser ? h(`${a.browser.name} ${a.browser.version}`) : ''}</p>
<p class="note">${NO_PROOF} ${h(hidden(a))}</p>
<h2>Findings (${a.findings.length})</h2>${findings || '<p>No active findings.</p>'}
<h2>Extensions (${a.extensions.length})</h2><table><thead><tr><th>Name</th><th>Version</th><th>State</th><th>Permissions</th><th>Site access</th><th>Note</th></tr></thead><tbody>${rows}</tbody></table>
<h2>Changes (${a.changes.length})</h2>${changes ? `<table><thead><tr><th>Noticed</th><th>Name</th><th>Change</th><th>Detail</th></tr></thead><tbody>${changes}</tbody></table>` : '<p>No recorded changes.</p>'}
<h2>Limits of this assessment</h2><ul>${a.limitations.map((l) => `<li>${h(l.detail)}</li>`).join('')}${a.gaps.map((g) => `<li>Not watched from ${iso(g.from)} to ${g.to === null ? 'now' : iso(g.to)}.</li>`).join('')}</ul>
</body></html>
`;
}

export function comparisonMarkdown(input: { from: number; to: number; changes: Change[]; /** Meaning of the site patterns if their names are left out, otherwise null. */ hosts: AccessCatalogue['hosts'] | null }): string {
  const m = escapeMarkdown;
  const hosts = (v: string[]) => (input.hosts ? [...new Set(v.map((h) => generalizeHost(h, input.hosts?.get(h))))] : v);
  const out = ['# BrowserGuard comparison', '', `- Earlier list: ${iso(input.from)}`, `- Later list: ${iso(input.to)}`, `- Differences: ${input.changes.length}`, '', 'The comparison shows two moments. Something that changed and changed back in between is not visible. An item that is no longer listed does not prove that it was uninstalled.', ''];
  for (const c of input.changes) {
    out.push(`## ${CHANGE[c.kind]}: ${m(c.name)}`, '', m(c.statement), '');
    const lines: [string, string[]][] = [['New permissions', c.addedPermissions], ['Permissions gone', c.removedPermissions], ['New site access', hosts(c.addedHosts)], ['Site access gone', hosts(c.removedHosts)]];
    for (const [label, values] of lines) if (values.length) out.push(`- ${label}: ${m(values.join(', '))}`);
    out.push('');
  }
  return `${out.join('\n')}\n`;
}
