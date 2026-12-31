import { describe, expect, it } from 'vitest';
import { needsReview, reviewState } from '../../src/shared/review.ts';
import type { Finding, FindingRecord, Review } from '../../src/shared/types.ts';

const record = (over: Partial<FindingRecord> = {}, f: Partial<Finding> = {}): FindingRecord => ({ id: '1', firstSeen: 1, lastSeen: 50, activeSince: 1, active: true, finding: { id: '1', fingerprint: 'f1', severity: 'high', ...f } as Finding, ...over });
const review = (over: Partial<Review> = {}): Review => ({ findingId: '1', status: 'done', note: '', reason: '', acceptedUntil: null, fingerprint: 'f1', updatedAt: 10, history: [], ...over });

describe('what a review still covers', () => {
  it.each<[string, FindingRecord, Review | undefined, object]>([
    ['nothing without a review', record(), undefined, { status: 'open', settled: false, reopened: null }],
    ['a finding that is done', record(), review(), { status: 'done', settled: true, reopened: null }],
    ['work in progress', record(), review({ status: 'reviewing' }), { status: 'reviewing', settled: false, reopened: null }],
    ['no other evidence', record({}, { fingerprint: 'f2' }), review(), { status: 'open', settled: false, reopened: 'changed' }],
    ['no other evidence, for an accepted risk', record({}, { fingerprint: 'f2' }), review({ status: 'accepted_risk' }), { status: 'open', settled: false, reopened: 'changed' }],
    ['no finding that went away and came back', record({ activeSince: 20 }), review(), { status: 'open', settled: false, reopened: 'returned' }],
    ['an accepted risk that came back unchanged', record({ activeSince: 20 }), review({ status: 'accepted_risk' }), { status: 'accepted_risk', settled: true, reopened: null }],
    ['a risk until its day', record(), review({ status: 'accepted_risk', acceptedUntil: 101 }), { status: 'accepted_risk', settled: true, reopened: null }],
    ['no risk after its day', record(), review({ status: 'accepted_risk', acceptedUntil: 100 }), { status: 'open', settled: false, reopened: 'expired' }],
  ])('covers %s', (_n, f, r, expected) => { expect(reviewState(f, r, 100)).toEqual(expected); });
  it('asks only for active findings with high or medium priority and without exception', () => {
    expect(needsReview(record(), undefined, 100)).toBe(true);
    expect(needsReview(record({ active: false }), undefined, 100)).toBe(false);
    expect(needsReview(record({}, { severity: 'low' }), undefined, 100)).toBe(false);
    expect(needsReview(record({}, { exception: 'x' }), undefined, 100)).toBe(false);
    expect(needsReview(record(), review(), 100)).toBe(false);
  });
});
