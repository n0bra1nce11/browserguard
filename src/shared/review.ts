// The one definition of what a review still covers and what waits for a person.
import type { FindingRecord, Review, ReviewStatus } from './types.ts';

export type Reopened = 'expired' | 'changed' | 'returned';
export interface ReviewState { status: ReviewStatus; settled: boolean; /** Why an earlier decision no longer counts. */ reopened: Reopened | null }

export function reviewState(record: FindingRecord, review: Review | undefined, now: number): ReviewState {
  if (!review) return { status: 'open', settled: false, reopened: null };
  if (review.status !== 'done' && review.status !== 'accepted_risk') return { status: review.status, settled: false, reopened: null };
  const again = (reopened: Reopened): ReviewState => ({ status: 'open', settled: false, reopened });
  // A decision was made about certain evidence. Other evidence needs another decision.
  if (review.fingerprint !== null && review.fingerprint !== record.finding.fingerprint) return again('changed');
  if (review.status === 'accepted_risk' && review.acceptedUntil !== null && review.acceptedUntil <= now) return again('expired');
  // "Done" means that the cause is gone. An accepted risk may come and go.
  if (review.status === 'done' && record.activeSince > review.updatedAt) return again('returned');
  return { status: review.status, settled: true, reopened: null };
}

export const needsReview = (record: FindingRecord, review: Review | undefined, now: number): boolean =>
  record.active && (record.finding.severity === 'high' || record.finding.severity === 'medium') && record.finding.exception === undefined && !reviewState(record, review, now).settled;
