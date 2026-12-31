import { noteKey } from '../shared/access.ts';
import { bool, list, nullable, obj, one, SchemaError, str, time } from '../shared/schema.ts';
import type { ChangeKind, ChangeRecord, CoverageRecord, FindingRecord, Limitation, Review, ReviewStatus, Snapshot, Evidence, Severity, Nature, Confidence, ScopeBreadth } from '../shared/types.ts';
import { type Reopened, reviewState } from '../shared/review.ts';
import { BREADTH } from '../shared/words.ts';

export const ASSESSMENT_FORMAT = 'browserguard.assessment/1';
const MAX_CHANGES = 1000;
const MAX_GAPS = 200;
export interface Include { hosts?: boolean; identifiers?: boolean; notes?: boolean }
export interface AssessmentInput { snapshot: Snapshot | null; findings: FindingRecord[]; reviews: Review[]; changes: ChangeRecord[]; coverage: CoverageRecord[]; /** What the engine knows about each site pattern. */ hosts: ReadonlyMap<string, ScopeBreadth> }
export interface Assessment {
  format: typeof ASSESSMENT_FORMAT; createdAt: number; collectedAt: number | null;
  browser: { family: string; name: string; version: string } | null;
  includes: { hosts: boolean; identifiers: boolean; notes: boolean };
  limitations: Limitation[];
  extensions: { ref: string; name: string; version: string; enabled: boolean; type: string; installType: string | null; permissions: string[] | null; hostPermissions: string[] | null; note: string }[];
  findings: { id: string; ruleId: string; title: string; severity: Severity; nature: Nature; confidence: Confidence; subject: string; evidence: Evidence[]; limitations: string[]; explanation: string; recommendation: string; firstSeen: number; lastSeen: number; status: ReviewStatus; reopened: Reopened | null; acceptedUntil: number | null; note: string; reason: string; exception: boolean }[];
  changes: { at: number; notBefore: number | null; kind: ChangeKind; name: string; fromVersion: string | null; toVersion: string | null; statement: string; addedPermissions: string[]; removedPermissions: string[]; addedHosts: string[]; removedHosts: string[] }[];
  gaps: { from: number; to: number | null; reason: string }[];
}

/** Says what a site pattern covers without the name. Patterns for every site name nobody, so they stay. */
export function generalizeHost(pattern: string, breadth: ScopeBreadth | undefined): string {
  if (/^(<all_urls>|(\*|https?|wss?):\/\/\*\/\*)$/.test(pattern)) return pattern;
  return breadth === undefined ? '[site name]' : `[${BREADTH[breadth].toLowerCase()}]`;
}
const unique = (v: string[]) => [...new Set(v)].sort();
const isHost = (v: string) => v === '<all_urls>' || v.includes('://');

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
  for (const c of input.changes) refOf(c.extensionId);
  const general = (h: string) => generalizeHost(h, input.hosts.get(h));
  const hosts = (v: string[]) => (includes.hosts ? v : unique(v.map(general)));
  // Older browsers and manifests list site patterns among the permissions.
  const permissions = (v: string[]) => (includes.hosts ? v : unique(v.map((p) => (isHost(p) ? general(p) : p))));
  // Evidence is written as sentences, so hidden values are replaced inside the text as well.
  // Known patterns go first, the longest one before its parts. Then everything that looks like an address.
  const known = [...input.hosts.keys()].filter((h) => h.length >= 4 && general(h) !== h).sort((a, b) => b.length - a.length);
  const text = (value: string): string => {
    let out = value;
    if (!includes.hosts) {
      for (const h of known) out = out.split(h).join(general(h));
      out = out.replace(/(?:[a-z*][a-z0-9+.*-]*:)?\/\/\S+/gi, (m) => {
        const [, address = m, end = ''] = /^(.*?)([.,;)]*)$/.exec(m) ?? [];
        return general(address) + end;
      });
    }
    if (!includes.identifiers) for (const [id, ref] of refs) if (id.length >= 4) out = out.split(id).join(ref);
    return out;
  };
  const reviews = new Map(input.reviews.map((r) => [r.findingId, r]));
  const active = input.findings.filter((f) => f.active);
  const gaps = input.coverage.filter((c) => c.kind === 'gap');
  const cut = (total: number, max: number, what: string): Limitation[] => (total > max ? [{ code: 'report_limit', detail: `This report lists the newest ${max} of ${total} ${what}.` }] : []);
  return {
    format: ASSESSMENT_FORMAT, createdAt, collectedAt: input.snapshot?.confirmedAt ?? null, browser: input.snapshot?.browser ?? null, includes,
    limitations: [
      ...(input.snapshot?.limitations ?? [{ code: 'no_inventory', detail: 'No extension list was collected.' }]),
      ...cut(input.changes.length, MAX_CHANGES, 'changes'), ...cut(gaps.length, MAX_GAPS, 'periods that nothing covered'),
      { code: 'gaps_need_monitoring', detail: 'Periods without coverage are recorded only while monitoring is on.' },
    ],
    extensions: extensions.map((e) => ({ ref: refOf(e.id), name: e.name, version: e.version, enabled: e.enabled, type: e.type, installType: e.installType, permissions: e.permissions && permissions(e.permissions), hostPermissions: e.hostPermissions && hosts(e.hostPermissions), note: includes.notes ? reviews.get(noteKey(e.id))?.note ?? '' : '' })),
    findings: active.map((record, n) => {
      const { finding: f, firstSeen, lastSeen } = record;
      const review = reviews.get(f.id);
      const state = reviewState(record, review, createdAt);
      // The name of a policy and of its rules is the person's own text, like a note.
      const own = f.policyId !== undefined && !includes.notes;
      return {
        // Identifiers of findings are made from the identifiers of extensions and sites.
        id: includes.identifiers && includes.hosts ? f.id : `finding-${n + 1}`,
        ruleId: f.ruleId, title: own ? 'Does not match one of your policies' : text(f.title), severity: f.severity, nature: f.nature, confidence: f.confidence, subject: f.subject.name,
        evidence: f.evidence.map((e) => ({ kind: e.kind, source: e.source, statement: text(e.statement), ...(e.location === undefined || (own && e.source === 'policy') ? {} : { location: text(e.location) }) })),
        limitations: f.limitations.map(text), explanation: f.explanation, recommendation: f.recommendation, firstSeen, lastSeen,
        status: state.status, reopened: state.reopened, acceptedUntil: review?.status === 'accepted_risk' ? review.acceptedUntil : null,
        note: includes.notes ? review?.note ?? '' : '', reason: includes.notes ? review?.reason ?? '' : '', exception: f.exception !== undefined,
      };
    }),
    changes: input.changes.slice(0, MAX_CHANGES).map((c) => ({
      at: c.at, notBefore: c.notBefore, kind: c.kind, name: c.name, fromVersion: c.fromVersion, toVersion: c.toVersion, statement: text(c.statement),
      addedPermissions: permissions(c.addedPermissions), removedPermissions: permissions(c.removedPermissions), addedHosts: hosts(c.addedHosts), removedHosts: hosts(c.removedHosts),
    })),
    gaps: gaps.slice(0, MAX_GAPS).map((g) => ({ from: g.from, to: g.to, reason: g.reason })),
  };
}

const texts = (max = 2000) => list(str(4000), max);
const schema = obj({
  format: one(ASSESSMENT_FORMAT), createdAt: time, collectedAt: nullable(time), browser: nullable(obj({ family: str(40), name: str(100), version: str(100) })),
  includes: obj({ hosts: bool, identifiers: bool, notes: bool }), limitations: list(obj({ code: str(64), detail: str(1000) }), 100),
  extensions: list(obj({ ref: str(300), name: str(300), version: str(100), enabled: bool, type: str(100), installType: nullable(str(300)), permissions: nullable(texts()), hostPermissions: nullable(texts()), note: str(4000) }), 2000),
  findings: list(obj({
    id: str(100), ruleId: str(40), title: str(300), severity: one('high', 'medium', 'low', 'info'), nature: one('context_review', 'declared_weakness', 'policy_mismatch', 'change_notice', 'coverage_gap'), confidence: one('low', 'medium', 'high'), subject: str(300),
    evidence: list(obj({ kind: one('observed', 'declared', 'derived', 'indicator', 'unknown', 'conflicting'), source: one('browser_api', 'browser_event', 'manifest_import', 'package_import', 'rule_engine', 'policy'), statement: str(4000), location: str(2000) }, ['location']), 200),
    limitations: texts(20), explanation: str(2000), recommendation: str(2000), firstSeen: time, lastSeen: time, status: one('open', 'reviewing', 'accepted_risk', 'done'), reopened: nullable(one('expired', 'changed', 'returned')), acceptedUntil: nullable(time), note: str(4000), reason: str(4000), exception: bool,
  }), 50_000),
  changes: list(obj({
    at: time, notBefore: nullable(time), kind: one('installed', 'removed', 'no_longer_reported', 'enabled', 'disabled', 'version_changed', 'permissions_expanded', 'permissions_reduced'), name: str(300), fromVersion: nullable(str(100)), toVersion: nullable(str(100)),
    statement: str(4000), addedPermissions: texts(), removedPermissions: texts(), addedHosts: texts(), removedHosts: texts(),
  }), MAX_CHANGES),
  gaps: list(obj({ from: time, to: nullable(time), reason: str(40) }), MAX_GAPS),
});

/** Reads an exported assessment. It is shown as a document and never mixed with local evidence. */
export function parseAssessment(text: string): Assessment {
  if (text.length > 20 * 1024 * 1024) throw new SchemaError('', 'the file is too large');
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { throw new SchemaError('', 'this is not a JSON file'); }
  return schema(raw, '') as Assessment;
}
