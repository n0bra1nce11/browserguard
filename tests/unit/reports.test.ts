// @vitest-environment happy-dom
import { describe, expect, it } from 'vitest';
import { type AssessmentInput, buildAssessment, parseAssessment } from '../../src/reports/assessment.ts';
import { comparisonMarkdown, csvCell, extensionsCsv, toHtml, toMarkdown } from '../../src/reports/formats.ts';
import { noteKey } from '../../src/shared/access.ts';
import type { Finding } from '../../src/shared/types.ts';
import { change, extension, snapshot } from './fixtures.ts';

const EVIL = '<img src=x onerror=alert(1)>"\'|`[x](javascript:alert(1))';
const ID = 'abcdefghijklmnopabcdefghijklmnop';
const finding: Finding = {
  id: 'BG-ACC-001-0011', fingerprint: 'f1', ruleId: 'BG-ACC-001', rulesetVersion: '1.0.0', title: 'Has access', severity: 'medium', nature: 'context_review', subject: { kind: 'extension', id: ID, name: EVIL },
  evidence: [{ kind: 'observed', source: 'browser_api', statement: `Reported site access: https://intranet.secret.example/*, <all_urls>. ${ID}` }], confidence: 'high', limitations: [], explanation: 'e', recommendation: 'r',
};
const input = (): AssessmentInput => ({
  snapshot: { ...snapshot(1000, [extension(ID, { name: EVIL, permissions: ['tabs'], hostPermissions: ['https://intranet.secret.example/*', '<all_urls>'] })]), id: 1, confirmedAt: 1000 },
  findings: [{ id: finding.id, finding, firstSeen: 1, lastSeen: 2, activeSince: 1, active: true }],
  reviews: [{ findingId: finding.id, status: 'accepted_risk', note: 'private note', reason: 'private reason', acceptedUntil: null, fingerprint: 'f1', updatedAt: 1, history: [] }],
  changes: [{ ...change('permissions_expanded', ID), name: EVIL, addedHosts: ['https://intranet.secret.example/*'], id: 1, at: 5, notBefore: 1, browser: 'chromium', permission: 'granted', limitations: [] }], coverage: [],
  hosts: new Map([['https://intranet.secret.example/*', 'single_host'], ['<all_urls>', 'all_sites']]),
});

describe('redaction', () => {
  it('hides hosts, identifiers and notes by default, everywhere', () => {
    const a = buildAssessment(input(), {}, 9);
    for (const text of [JSON.stringify(a), toHtml(a), toMarkdown(a), extensionsCsv(a)]) {
      for (const secret of ['intranet.secret', ID, 'private note', 'private reason']) expect(text).not.toContain(secret);
    }
    expect(a.extensions[0]?.hostPermissions).toEqual(['<all_urls>', '[one host]']);
    expect(a.findings[0]?.status).toBe('accepted_risk');
  });
  it('includes them only when asked', () => {
    const text = JSON.stringify(buildAssessment(input(), { hosts: true, identifiers: true, notes: true }, 9));
    for (const secret of ['intranet.secret', ID, 'private note']) expect(text).toContain(secret);
  });
  it('includes notes about extensions only when asked', () => {
    const i = input();
    i.reviews.push({ findingId: noteKey(ID), status: 'open', note: 'team tool', reason: '', acceptedUntil: null, fingerprint: 'f1', updatedAt: 1, history: [] });
    expect(JSON.stringify(buildAssessment(i, {}, 9))).not.toContain('team tool');
    const a = buildAssessment(i, { notes: true }, 9);
    for (const text of [toHtml(a), toMarkdown(a), extensionsCsv(a)]) expect(text).toContain('team tool');
    expect(parseAssessment(JSON.stringify(a))).toEqual(a);
  });
  it('keeps "not reported" apart from "none"', () => {
    const i = input();
    if (i.snapshot) i.snapshot.extensions = [extension('x', { permissions: null, hostPermissions: null })];
    const a = buildAssessment(i, {}, 9);
    expect(a.extensions[0]?.permissions).toBeNull();
    expect(extensionsCsv(a)).toContain('not reported');
  });
});

describe('what else could identify someone', () => {
  const secret = (change_: (i: AssessmentInput) => void, include = {}) => { const i = input(); change_(i); const a = buildAssessment(i, include, 9); return [JSON.stringify(a), toHtml(a), toMarkdown(a), extensionsCsv(a)].join('\n'); };
  const evidence = (statement: string) => (i: AssessmentInput) => { const f = i.findings[0]; if (f) f.finding = { ...f.finding, evidence: [{ kind: 'observed', source: 'browser_api', statement }] }; };
  it('site names in unusual places', () => {
    expect(secret(evidence('Sites: https://a.example/x,y;private-path, then //cdn.private.example/z.'))).not.toMatch(/private/);
    expect(secret((i) => { i.snapshot?.extensions[0]?.permissions?.push('https://old.private.example/*'); })).not.toMatch(/private/);
    expect(secret((i) => { i.hosts = new Map([...i.hosts, ['*://*.private-name/*', 'broad_suffix']]); i.snapshot?.extensions[0]?.hostPermissions?.push('*://*.private-name/*'); evidence('Reaches *://*.private-name/* now')(i); })).not.toMatch(/private-name/);
  });
  it('names that a person gave to a policy', () => {
    const policy = (i: AssessmentInput) => { const f = i.findings[0]; if (f) f.finding = { ...f.finding, title: 'Does not match the policy "Project Falcon"', nature: 'policy_mismatch', policyId: 'policy-falcon', evidence: [{ kind: 'derived', source: 'policy', statement: 's', location: 'policy-falcon/rule-1' }] }; };
    expect(secret(policy)).not.toMatch(/falcon/i);
    expect(secret(policy, { notes: true })).toMatch(/Project Falcon/);
  });
  it('finding identifiers, which are made from extension identifiers', () => {
    expect(secret(() => undefined)).not.toContain('BG-ACC-001-0011');
    expect(secret(() => undefined, { identifiers: true, hosts: true })).toContain('BG-ACC-001-0011');
  });
});

describe('completeness', () => {
  it('an expired or outdated review is reported as open again', () => {
    const i = input(); const r = i.reviews[0]; if (r) r.acceptedUntil = 8;
    expect(buildAssessment(i, {}, 9).findings[0]).toMatchObject({ status: 'open', reopened: 'expired', acceptedUntil: 8 });
    expect(toMarkdown(buildAssessment(i, {}, 9))).toContain('expired');
  });
  it('says what a limit left out', () => {
    const i = input(); const c = i.changes[0];
    if (c) i.changes = Array.from({ length: 1001 }, (_v, n) => ({ ...c, id: n }));
    i.coverage = Array.from({ length: 201 }, (_v, n) => ({ id: n, kind: 'gap' as const, from: n, to: n + 1, reason: 'not_running' as const }));
    const a = buildAssessment(i, {}, 9);
    expect(toHtml(a)).toMatch(/1000 of 1001 changes/); expect(toMarkdown(a)).toMatch(/200 of 201 periods/);
    expect(parseAssessment(JSON.stringify(a))).toEqual(a);
  });
  it('lists changes with gained and lost access in both reading formats', () => {
    const i = input(); const c = i.changes[0]; if (c) { c.removedPermissions = ['history']; c.addedPermissions = ['cookies']; }
    const a = buildAssessment(i, {}, 9);
    for (const text of [toHtml(a), toMarkdown(a)]) { expect(text).toContain('history'); expect(text).toContain('cookies'); expect(text).toContain('only while monitoring'); }
  });
  it('rejects impossible times', () => { expect(() => parseAssessment(JSON.stringify({ ...buildAssessment(input(), {}, 9), createdAt: 1e300 }))).toThrow(/time/); });
});

describe('injection safety', () => {
  const a = buildAssessment(input(), { hosts: true, identifiers: true, notes: true }, 9);
  it('HTML contains no markup from outside', () => {
    const html = toHtml(a);
    expect(html).not.toMatch(/<img|<script|<svg|<iframe/i);
    expect(html).toContain("default-src 'none'");
    const page = new DOMParser().parseFromString(html, 'text/html');
    expect(page.querySelectorAll('img,script,svg,iframe,a,link,object,embed,form').length).toBe(0);
    const names = [...page.querySelectorAll('*')].flatMap((e) => e.getAttributeNames());
    expect(names.filter((n) => /^on|^src$|^href$/i.test(n))).toEqual([]);
    expect(page.body.textContent).toContain(EVIL);
  });
  it('Markdown cannot create links, HTML or table cells', () => {
    const md = toMarkdown(a);
    expect(md).not.toContain('<img');
    expect(md).not.toMatch(/(?<!\\)\[x(?<!\\)\]\(/);
    expect(md).toContain('\\|');
  });
  it.each(['=1+1', '+1', '-1', '@SUM(A1)', '\t=1', '\r=1', ' =1', '\uff1d1', '|calc'])('CSV neutralizes %j', (v) => { expect(csvCell(v)).toMatch(/^"'/); });
  it('CSV quotes separators', () => { expect(csvCell('a",\nb')).toBe('"a"",\nb"'); });
});

describe('portable assessment', () => {
  it('round-trips', () => { const a = buildAssessment(input(), {}, 9); expect(parseAssessment(JSON.stringify(a))).toEqual(a); });
  it('rejects anything else', () => {
    expect(() => parseAssessment('{}')).toThrow();
    expect(() => parseAssessment(JSON.stringify({ ...buildAssessment(input(), {}, 9), x: 1 }))).toThrow(/unknown field/);
  });
});
it('comparison reports state their period and limits', () => {
  const md = comparisonMarkdown({ from: 1000, to: 2000, changes: [change('no_longer_reported', 'a')], hosts: null });
  expect(md).toContain('No longer listed');
  expect(md).toContain('does not prove');
});
