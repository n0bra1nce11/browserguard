import { useState } from 'react';
import { needsReview } from '../../../shared/review.ts';
import { CHANGE, NO_PROOF, when } from '../../../shared/words.ts';
import { Empty, Page, plural, Priority } from '../../components/parts.tsx';
import { useApp } from '../context.tsx';
import { AccessMap } from '../map-view.tsx';
import { extensionLink, Freshness, hasAccess, reach, RefreshButton } from './shared.tsx';

export function Overview() {
  const { data } = useApp();
  const [now] = useState(() => Date.now());
  const { status, snapshot } = data;
  const items = snapshot?.extensions.filter((e) => e.type !== 'theme' && !e.isSelf) ?? [];
  const everywhere = items.filter((e) => e.enabled && reach(e, data) === 'all_sites').length;
  const open = data.findings.filter((f) => needsReview(f, data.reviews.get(f.id), now));
  const rank = { high: 0, medium: 1, low: 2, info: 3 };
  open.sort((a, b) => rank[a.finding.severity] - rank[b.finding.severity] || b.firstSeen - a.firstSeen);

  const waiting = new Set(open.filter((f) => f.finding.subject.kind === 'extension').map((f) => f.finding.subject.id));
  const monitoring = status.monitoring.effective ? ['Monitoring is on.', `Since ${when(status.monitoring.since)}. ${status.monitoring.scheduled ? `BrowserGuard also checks every ${status.prefs.intervalMinutes >= 60 ? plural(status.prefs.intervalMinutes / 60, 'hour') : `${status.prefs.intervalMinutes} minutes`} while the browser runs.` : 'Scheduled checks are off.'}`]
    : status.monitoring.enabled ? ['Monitoring is paused.', 'Extension access is off.'] : ['Monitoring is off.', 'Changes are found only when you refresh the list.'];
  const watching = <p className="watching"><strong>{monitoring[0]}</strong> {monitoring[1]} <a href="#/permission-center">Change this</a></p>;

  if (!snapshot) return <Page title="Overview" intro="What your browser reports about the extensions you have installed." actions={<RefreshButton />}>
    <Empty title={hasAccess(data) ? 'Ready to read your extension list' : 'Extension access is off'}>
      <p>{hasAccess(data) ? 'Refresh the list to make the first assessment.' : 'To list your extensions, BrowserGuard needs one browser permission. The permission center explains what it allows before you decide.'}</p>
      <p>You can also <a href="#/analysis">analyze an extension file</a>. That needs no permission.</p>
    </Empty>
    {watching}
  </Page>;
  return <Page title={everywhere === 0 ? 'No extension reports access to every website' : `${plural(everywhere, 'extension')} can reach every website`}
    intro={`${plural(items.length, 'other extension')}, placed by the site access that the browser reports. The closer to the center, the wider the access.`} actions={<RefreshButton />}>
    <Freshness />
    <div className="watchtower">
      {items.length === 0 ? <Empty title="No other extensions"><p>The browser lists only BrowserGuard.</p></Empty>
        : <AccessMap items={items.map((e) => ({ id: e.id, name: e.name, reach: reach(e, data), enabled: e.enabled, urgent: waiting.has(e.id) }))} />}
      <div className="side">
        <section><h2>{open.length === 0 ? 'Nothing needs your review' : open.length === 1 ? '1 finding needs your review' : `${open.length} findings need your review`}</h2>
          {open.length === 0 ? <p>{NO_PROOF}</p> : <ul className="brief">{open.slice(0, 4).map((f) => <li key={f.id}><span className="line"><span className="sub">{f.finding.subject.name}</span><Priority level={f.finding.severity} /></span><a href={`#/findings/${encodeURIComponent(f.id)}`}>{f.finding.title}</a></li>)}</ul>}
          {open.length > 4 && <p><a href="#/findings">See all {open.length}</a></p>}
        </section>
        <section><h2>Recent changes</h2>
          {data.changes.length === 0 ? <p>No changes recorded since the first list on {when(data.snapshots.at(-1)?.at)}.</p> : <ul className="brief">{data.changes.slice(0, 4).map((c) => <li key={c.id}><span className="line"><a href={extensionLink(c.extensionId)}>{c.name}</a><time>{when(c.at)}</time></span><span className="sub">{CHANGE[c.kind]}</span></li>)}</ul>}
          {data.changes.length > 4 && <p><a href="#/history">See the full history</a></p>}
        </section>
        {watching}
      </div>
    </div>
  </Page>;
}
