import type { Data } from '../context.tsx';
import { useApp } from '../context.tsx';
import type { ExtensionRecord, Review, ScopeBreadth } from '../../../shared/types.ts';
import { widest } from '../../../shared/access.ts';
import { BREADTH, when } from '../../../shared/words.ts';
import { Empty, Notice, useAction } from '../../components/parts.tsx';

export const extensionLink = (id: string) => `#/extensions/${encodeURIComponent(id)}`;
export const usable = (s: string) => s === 'granted' || s === 'mandatory';
export const hasAccess = (data: Data) => usable(data.status.permissions.management);
export const reach = (e: ExtensionRecord, data: Data): ScopeBreadth | null | 'unknown' => (e.hostPermissions === null ? 'unknown' : widest(e.hostPermissions, data.access.hosts));
export const reachText = (r: ReturnType<typeof reach>): string => (r === 'unknown' ? 'Not reported' : r === null ? 'None reported' : BREADTH[r]);
export const isSettled = (r: Review | undefined, now: number): boolean => r?.status === 'done' || (r?.status === 'accepted_risk' && (r.acceptedUntil === null || r.acceptedUntil > now));

export function RefreshButton() {
  const { refresh, data } = useApp();
  const action = useAction();
  if (!hasAccess(data)) return <a className="button" href="#/permission-center">Open permission center</a>;
  return <>{action.result}<button type="button" className="primary" disabled={action.busy} onClick={() => {
    action.run(async () => { const r = await refresh(); if (r.status !== 'ok') throw new Error(r.message); return 'List refreshed'; });
  }}>Refresh list</button></>;
}
/** Says how current the list is. Stored data stays readable without access, but never looks live. */
export function Freshness() {
  const { data } = useApp();
  if (!data.snapshot) return null;
  const { lastAttempt } = data.status;
  if (!hasAccess(data)) return <Notice tone="warn">This list is from {when(data.snapshot.confirmedAt)} and is not up to date. Extension access is off.</Notice>;
  if (lastAttempt && lastAttempt.status !== 'ok') return <Notice tone="error">The last refresh failed: {lastAttempt.message} The list below is from {when(data.snapshot.confirmedAt)}.</Notice>;
  return <p className="muted">List from {when(data.snapshot.confirmedAt)}.</p>;
}
export function NoList() {
  const { data } = useApp();
  return <Empty title="No extension list yet">{hasAccess(data) ? <p>Refresh the list to read it from the browser.</p> : <><p>Extension access is off, so BrowserGuard cannot list your extensions. You decide in the permission center.</p><p>You can analyze extension files without this access.</p></>}</Empty>;
}
