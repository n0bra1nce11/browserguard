import { noteKey } from '../shared/access.ts';
import { bool, int, list, nullable, num, obj, one, SchemaError, str } from '../shared/schema.ts';
import type { ChangeKind, ChangeRecord, CoverageRecord, FindingRecord, Limitation, Review, ReviewStatus, Snapshot, Evidence, Severity, Nature, Confidence } from '../shared/types.ts';

export const ASSESSMENT_FORMAT = 'browserguard.assessment/1';
export interface Include { hosts?: boolean; identifiers?: boolean; notes?: boolean }
export interface AssessmentInput { snapshot: Snapshot | null; findings: FindingRecord[]; reviews: Review[]; changes: ChangeRecord[]; coverage: CoverageRecord[] }
export interface Assessment {
  format: typeof ASSESSMENT_FORMAT; createdAt: number; collectedAt: number | null;
  browser: { family: string; name: string; version: string } | null;
  includes: { hosts: boolean; identifiers: boolean; notes: boolean };
  limitations: Limitation[];
  extensions: { ref: string; name: string; version: string; enabled: boolean; type: string; installType: string | null; permissions: string[] | null; hostPermissions: string[] | null; note: string }[];
  findings: { id: string; ruleId: string; title: string; severity: Severity; nature: Nature; confidence: Confidence; subject: string; evidence: Evidence[]; limitations: string[]; explanation: string; recommendation: string; firstSeen: number; lastSeen: number; status: ReviewStatus; note: string; reason: string; exception: boolean }[];
  changes: { at: number; notBefore: number | null; kind: ChangeKind; name: string; fromVersion: string | null; toVersion: string | null; statement: string; addedPermissions: string[]; removedPermissions: string[]; addedHosts: string[]; removedHosts: string[] }[];
  gaps: { from: number; to: number | null; reason: string }[];
}

/** Replaces a host pattern by what it covers. Patterns for every site name nobody, so they stay. */
export function generalizeHost(pattern: string): string {
  if (/^(<all_urls>|(\*|https?|wss?):\/\/\*\/.*)$/.test(pattern)) return pattern.startsWith('<') ? pattern : pattern.replace(/\/[^/].*$|(?<=\/\*)\/.*$/, (m) => (m === '/*' ? m : '/…'));
  if (/^file:/.test(pattern)) return '[local files]';
  if (/:\/\/\*\.[^./]+\//.test(pattern)) return '[one domain ending]';
  if (/:\/\/\*\./.test(pattern)) return '[one domain and its subdomains]';
  return '[one host]';
}
const unique = (v: string[]) => [...new Set(v)].sort();

export function buildAssessment(input: AssessmentInput, include: Include, createdAt: number): Assessment {
  const includes = { hosts: include.hosts === true, identifiers: include.identifiers === true, notes: include.notes === true };
  const extensions = input.snapshot?.extensions ?? [];
  const refs = new Map<string, string>();
  const refOf = (id: string): string => {
    if (includes.identifiers) return id;
    const known = refs.get(id) ?? `item-${refs.size + 1}`;
    refs.set(id, known);
    return known;
  };
  for (const e of extensions) refOf(e.id);
  const hosts = (v: string[]) => (includes.hosts ? v : unique(v.map(generalizeHost)));
  // Evidence is written as sentences, so hidden values are replaced inside the text as well.
  const text = (value: string): string => {
    let out = includes.hosts ? value : value.replace(/(?:[a-z*][a-z0-9+.*-]*:)?\/\/[^\s,;)]+/gi, (m) => generalizeHost(m.replace(/\.$/, '')) + (m.endsWith('.') ? '.' : ''));
    if (!includes.identifiers) for (const [id, ref] of refs) if (id.length >= 4) out = out.split(id).join(ref);
    return out;
  };
  const reviews = new Map(input.reviews.map((r) => [r.findingId, r]));
  return {
    format: ASSESSMENT_FORMAT, createdAt, collectedAt: input.snapshot?.confirmedAt ?? null, browser: input.snapshot?.browser ?? null, includes,
    limitations: input.snapshot?.limitations ?? [{ code: 'no_inventory', detail: 'No extension list was collected.' }],
    extensions: extensions.map((e) => ({ ref: refOf(e.id), name: e.name, version: e.version, enabled: e.enabled, type: e.type, installType: e.installType, permissions: e.permissions, hostPermissions: e.hostPermissions && hosts(e.hostPermissions), note: includes.notes ? reviews.get(noteKey(e.id))?.note ?? '' : '' })),
    findings: input.findings.filter((f) => f.active).map(({ finding: f, firstSeen, lastSeen }) => {
      const review = reviews.get(f.id);
      return {
        id: f.id, ruleId: f.ruleId, title: f.title, severity: f.severity, nature: f.nature, confidence: f.confidence, subject: f.subject.name,
        evidence: f.evidence.map((e) => ({ kind: e.kind, source: e.source, statement: text(e.statement), ...(e.location === undefined ? {} : { location: text(e.location) }) })),
        limitations: f.limitations, explanation: f.explanation, recommendation: f.recommendation, firstSeen, lastSeen,
        status: review?.status ?? 'open', note: includes.notes ? review?.note ?? '' : '', reason: includes.notes ? review?.reason ?? '' : '', exception: f.exception !== undefined,
      };
    }),
    changes: input.changes.slice(0, 1000).map((c) => ({
      at: c.at, notBefore: c.notBefore, kind: c.kind, name: c.name, fromVersion: c.fromVersion, toVersion: c.toVersion, statement: text(c.statement),
      addedPermissions: c.addedPermissions, removedPermissions: c.removedPermissions, addedHosts: hosts(c.addedHosts), removedHosts: hosts(c.removedHosts),
    })),
    gaps: input.coverage.filter((c) => c.kind === 'gap').slice(0, 200).map((c) => ({ from: c.from, to: c.to, reason: c.reason })),
  };
}

const texts = (max = 2000) => list(str(4000), max);
const schema = obj({
  format: one(ASSESSMENT_FORMAT), createdAt: num, collectedAt: nullable(num), browser: nullable(obj({ family: str(40), name: str(100), version: str(100) })),
  includes: obj({ hosts: bool, identifiers: bool, notes: bool }), limitations: list(obj({ code: str(64), detail: str(1000) }), 100),
  extensions: list(obj({ ref: str(300), name: str(300), version: str(100), enabled: bool, type: str(100), installType: nullable(str(300)), permissions: nullable(texts()), hostPermissions: nullable(texts()), note: str(4000) }), 2000),
  findings: list(obj({
    id: str(100), ruleId: str(40), title: str(300), severity: one('high', 'medium', 'low', 'info'), nature: one('context_review', 'declared_weakness', 'policy_mismatch', 'change_notice', 'coverage_gap'), confidence: one('low', 'medium', 'high'), subject: str(300),
    evidence: list(obj({ kind: one('observed', 'declared', 'derived', 'indicator', 'unknown', 'conflicting'), source: one('browser_api', 'browser_event', 'manifest_import', 'package_import', 'rule_engine', 'policy'), statement: str(4000), location: str(2000) }, ['location']), 200),
    limitations: texts(20), explanation: str(2000), recommendation: str(2000), firstSeen: num, lastSeen: num, status: one('open', 'reviewing', 'accepted_risk', 'done'), note: str(4000), reason: str(4000), exception: bool,
  }), 50_000),
  changes: list(obj({
    at: num, notBefore: nullable(num), kind: one('installed', 'removed', 'no_longer_reported', 'enabled', 'disabled', 'version_changed', 'permissions_expanded', 'permissions_reduced'), name: str(300), fromVersion: nullable(str(100)), toVersion: nullable(str(100)),
    statement: str(4000), addedPermissions: texts(), removedPermissions: texts(), addedHosts: texts(), removedHosts: texts(),
  }), 1000),
  gaps: list(obj({ from: int, to: nullable(int), reason: str(40) }), 200),
});

/** Reads an exported assessment. It is shown as a document and never mixed with local evidence. */
export function parseAssessment(text: string): Assessment {
  if (text.length > 20 * 1024 * 1024) throw new SchemaError('', 'the file is too large');
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { throw new SchemaError('', 'this is not a JSON file'); }
  return schema(raw, '') as Assessment;
}
