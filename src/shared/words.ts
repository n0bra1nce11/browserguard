// Wording used by the interface and the reports, kept in one place so it stays consistent.
import type { ChangeKind, Confidence, EvidenceKind, Nature, ReviewStatus, ScopeBreadth, Severity } from './types.ts';

export const SEVERITY: Record<Severity, string> = { high: 'High priority', medium: 'Medium priority', low: 'Low priority', info: 'Information' };
export const EVIDENCE: Record<EvidenceKind, [label: string, meaning: string]> = {
  observed: ['Observed', 'Reported directly by the browser.'],
  declared: ['Declared', 'Written in an imported manifest.'],
  derived: ['Derived', 'Concluded by a fixed rule.'],
  indicator: ['Indicator', 'A code pattern that needs review. The code was not run.'],
  unknown: ['Unknown', 'Not available or not supported.'],
  conflicting: ['Conflicting', 'Sources disagree.'],
};
export const NATURE: Record<Nature, [label: string, meaning: string]> = {
  context_review: ['Needs context', 'Normal for some extensions. Whether it fits depends on what the extension is for.'],
  declared_weakness: ['Weak setting', 'A setting in the package that lowers its own protection.'],
  policy_mismatch: ['Policy mismatch', 'Does not meet a rule that you wrote.'],
  change_notice: ['Change', 'Something is different from the previous list.'],
  coverage_gap: ['Not covered', 'BrowserGuard could not check this.'],
};
export const CONFIDENCE: Record<Confidence, string> = { high: 'High confidence', medium: 'Medium confidence', low: 'Low confidence' };
export const CHANGE: Record<ChangeKind, string> = {
  installed: 'New in the list', removed: 'Removed', no_longer_reported: 'No longer listed', enabled: 'Turned on', disabled: 'Turned off',
  version_changed: 'Version changed', permissions_expanded: 'Gained access', permissions_reduced: 'Lost access',
};
export const REVIEW: Record<ReviewStatus, string> = { open: 'Open', reviewing: 'In review', accepted_risk: 'Risk accepted', done: 'Done' };
export const REOPENED = { expired: 'the accepted period has expired', changed: 'the evidence changed after the last review', returned: 'it came back after it was done' } as const;
export const BREADTH: Record<ScopeBreadth, string> = {
  all_sites: 'Every website', broad_suffix: 'A group of unrelated domains', files: 'Local files', domain_and_subdomains: 'One domain and its subdomains',
  single_host: 'One host', browser_pages: 'Browser pages', local: 'This computer', unrecognized: 'Not understood',
};
export const NO_PROOF = 'These results describe possible access and code patterns. They do not show what an extension did, and a short list does not prove that an extension is safe.';
export const when = (at: number | null | undefined): string => (typeof at === 'number' ? new Date(at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : 'Never');
