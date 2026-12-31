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
  id: 'BG-ACC-001-0011', ruleId: 'BG-ACC-001', rulesetVersion: '1.0.0', title: 'Has access', severity: 'medium', nature: 'context_review', subject: { kind: 'extension', id: ID, name: EVIL },
  evidence: [{ kind: 'observed', source: 'browser_api', statement: `Reported site access: https://intranet.secret.example/*, <all_urls>. ${ID}` }], confidence: 'high', limitations: [], explanation: 'e', recommendation: 'r',
};
const input = (): AssessmentInput => ({
  snapshot: { ...snapshot(1000, [extension(ID, { name: EVIL, permissions: ['tabs'], hostPermissions: ['https://intranet.secret.example/*', '<all_urls>'] })]), id: 1, confirmedAt: 1000 },
  findings: [{ id: finding.id, finding, firstSeen: 1, lastSeen: 2, active: true }],
  reviews: [{ findingId: finding.id, status: 'accepted_risk', note: 'private note', reason: 'private reason', acceptedUntil: null, updatedAt: 1, history: [] }],
  changes: [{ ...change('permissions_expanded', ID), name: EVIL, addedHosts: ['https://intranet.secret.example/*'], id: 1, at: 5, notBefore: 1, browser: 'chromium', permission: 'granted', limitations: [] }], coverage: [],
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
    i.reviews.push({ findingId: noteKey(ID), status: 'open', note: 'team tool', reason: '', acceptedUntil: null, updatedAt: 1, history: [] });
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
  const md = comparisonMarkdown({ from: 1000, to: 2000, changes: [change('no_longer_reported', 'a')], redact: true });
  expect(md).toContain('No longer listed');
  expect(md).toContain('does not prove');
});
