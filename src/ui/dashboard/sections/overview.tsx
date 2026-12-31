import { useState } from 'react';
import { CHANGE, NO_PROOF, when } from '../../../shared/words.ts';
import { Empty, Page, plural, Priority } from '../../components/parts.tsx';
import { useApp } from '../context.tsx';
import { extensionLink, Freshness, hasAccess, isSettled, reach, RefreshButton } from './shared.tsx';

export function Overview() {
  const { data } = useApp();
  const [now] = useState(() => Date.now());
  const { status, snapshot } = data;
  const items = snapshot?.extensions.filter((e) => e.type !== 'theme' && !e.isSelf) ?? [];
  const everywhere = items.filter((e) => e.enabled && reach(e, data) === 'all_sites').length;
  const silent = items.filter((e) => reach(e, data) === 'unknown').length;
  const open = data.findings.filter((f) => f.active && !f.finding.exception && (f.finding.severity === 'high' || f.finding.severity === 'medium') && !isSettled(data.reviews.get(f.id), now));
  const rank = { high: 0, medium: 1, low: 2, info: 3 };
  open.sort((a, b) => rank[a.finding.severity] - rank[b.finding.severity] || b.firstSeen - a.firstSeen);

  return <Page title="Overview" intro="What your browser reports about the extensions you have installed." actions={<RefreshButton />}>
    {!snapshot ? <Empty title={hasAccess(data) ? 'Ready to read your extension list' : 'Extension access is off'}>
      <p>{hasAccess(data) ? 'Refresh the list to make the first assessment.' : 'To list your extensions, BrowserGuard needs one browser permission. The permission center explains what it allows before you decide.'}</p>
      <p>You can also <a href="#/analysis">analyze an extension file</a>. That needs no permission.</p>
    </Empty> : <>
      <p className="statement">
        <a href="#/extensions">{plural(items.length, 'other extension')}</a>. <a href="#/extensions">{everywhere === 1 ? '1 can' : `${everywhere} can`} read or change every website</a>. <a href="#/findings">{open.length === 1 ? '1 finding needs' : `${open.length} findings need`} your review</a>.
      </p>
      {silent > 0 && <p className="muted">Your browser did not report access for {plural(silent, 'extension')}, so {silent === 1 ? 'it is' : 'they are'} not counted.</p>}
      <Freshness />
      <section><h2>Needs your review</h2>
        {open.length === 0 ? <p>Nothing is waiting for you. {NO_PROOF}</p> : <ul className="rows">{open.slice(0, 6).map((f) => <li key={f.id}><a href={`#/findings/${encodeURIComponent(f.id)}`}>{f.finding.title}</a><span className="sub">{f.finding.subject.name}</span><Priority level={f.finding.severity} /></li>)}</ul>}
        {open.length > 6 && <p><a href="#/findings">See all {open.length}</a></p>}
      </section>
      <section><h2>Recent changes</h2>
        {data.changes.length === 0 ? <p>No changes recorded since the first list on {when(data.snapshots.at(-1)?.at)}.</p> : <ul className="rows">{data.changes.slice(0, 5).map((c) => <li key={c.id}><a href={extensionLink(c.extensionId)}>{c.name}</a><span className="sub">{CHANGE[c.kind]}</span><time>{when(c.at)}</time></li>)}</ul>}
        {data.changes.length > 5 && <p><a href="#/history">See the full history</a></p>}
      </section>
    </>}
    <section><h2>Watching for changes</h2>
      <p>{status.monitoring.effective ? `Monitoring is on since ${when(status.monitoring.since)}. ${status.monitoring.scheduled ? `BrowserGuard also checks every ${status.prefs.intervalMinutes >= 60 ? plural(status.prefs.intervalMinutes / 60, 'hour') : `${status.prefs.intervalMinutes} minutes`} while the browser runs.` : 'Scheduled checks are off.'}` : status.monitoring.enabled ? 'Monitoring is paused because extension access is off.' : 'Monitoring is off. Changes are found only when you refresh the list.'} <a href="#/permission-center">Change this</a></p>
    </section>
  </Page>;
}
