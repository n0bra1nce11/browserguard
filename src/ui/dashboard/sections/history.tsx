import { useState } from 'react';
import { comparisonMarkdown } from '../../../reports/formats.ts';
import { readCatalogue } from '../../../shared/access.ts';
import type { Change, ChangeKind, ChangeRecord } from '../../../shared/types.ts';
import { CHANGE, when } from '../../../shared/words.ts';
import { Check, Codes, Empty, Field, fileDate, Limited, Page, plural, saveFile, Select, useAction } from '../../components/parts.tsx';
import { useApp } from '../context.tsx';
import { extensionLink, Freshness, RefreshButton } from './shared.tsx';

const REASON = { not_running: 'The browser was closed or BrowserGuard was turned off for some of this time.', permission_missing: 'Extension access was off.', user: '' };
const Deltas = ({ change: c }: { change: Change }) => {
  const rows: [string, string[]][] = [['New permissions', c.addedPermissions], ['Permissions gone', c.removedPermissions], ['New site access', c.addedHosts], ['Site access gone', c.removedHosts]];
  const used = rows.filter(([, v]) => v.length > 0);
  return used.length === 0 ? null : <dl className="facts">{used.map(([k, v]) => <div key={k}><dt>{k}</dt><dd><Codes values={v} /></dd></div>)}</dl>;
};
const Window = ({ change: c }: { change: ChangeRecord }) => <span className="muted">{c.source === 'browser_event' ? `Noticed ${when(c.at)}` : c.notBefore === null ? `Before ${when(c.at)}` : `Between ${when(c.notBefore)} and ${when(c.at)}`}</span>;

export function History() {
  const { data } = useApp();
  const [query, setQuery] = useState('');
  const [kind, setKind] = useState<'all' | ChangeKind>('all');
  const q = query.trim().toLowerCase();
  const rows = data.changes.filter((c) => (kind === 'all' || c.kind === kind) && (!q || [c.name, c.extensionId, ...c.addedPermissions, ...c.addedHosts].some((t) => t.toLowerCase().includes(q))));
  const gaps = data.coverage.filter((c) => c.kind === 'gap');
  return <Page title="History" intro="Differences between stored lists, and the periods that nothing covers." actions={<RefreshButton />}>
    <Freshness />
    <div className="filters"><Field label="Search history">{(p) => <input {...p} type="search" value={query} onChange={(e) => { setQuery(e.target.value); }} />}</Field>
      <Select label="Change" value={kind} onChange={setKind} options={[['all', 'Any'], ...(Object.entries(CHANGE) as [ChangeKind, string][])]} /></div>
    {rows.length === 0 ? <Empty title={data.changes.length === 0 ? 'No changes recorded yet' : 'No change matches'}><p>{data.snapshots.length === 0 ? 'The first list becomes the starting point. Later lists are compared with it.' : `${plural(data.snapshots.length, 'list')} stored since ${when(data.snapshots.at(-1)?.at)}.`}</p></Empty>
      : <Limited className="timeline" items={rows} render={(c) => <li key={c.id}><p><strong>{CHANGE[c.kind]}</strong> <a href={extensionLink(c.extensionId)}>{c.name}</a>{c.fromVersion && c.toVersion && c.fromVersion !== c.toVersion ? ` ${c.fromVersion} to ${c.toVersion}` : ''}</p><p>{c.statement} <Window change={c} /></p><Deltas change={c} /></li>} step={50} />}
    <CompareLists />
    <section><h2>Not covered</h2>{gaps.length === 0 ? <p>No gaps recorded. BrowserGuard records gaps only while monitoring is turned on.</p> : <Limited className="plain" items={gaps} step={20} render={(g) => <li key={g.id}>{when(g.from)} to {g.to === null ? 'now' : when(g.to)}. {REASON[g.reason]}</li>} />}</section>
  </Page>;
}

function CompareLists() {
  const { data, engine } = useApp();
  const [from, setFrom] = useState(0);
  const [to, setTo] = useState(0);
  const [redact, setRedact] = useState(true);
  const [result, setResult] = useState<{ from: number; to: number; changes: Change[] } | null>(null);
  const action = useAction();
  if (data.snapshots.length < 2) return null;
  const options: [number, string][] = [[0, 'Choose a list'], ...data.snapshots.map((s): [number, string] => [s.id, `${when(s.at)} (${plural(s.extensions.length, 'item')})`])];
  const a = data.snapshots.find((s) => s.id === Math.min(from, to)); const b = data.snapshots.find((s) => s.id === Math.max(from, to));
  return <section><h2>Compare two lists</h2>
    <div className="filters"><Select label="First list" value={from} options={options} onChange={(v) => { setFrom(v); setResult(null); }} /><Select label="Second list" value={to} options={options} onChange={(v) => { setTo(v); setResult(null); }} />
      <button type="button" disabled={!a || !b || a.id === b.id || action.busy} onClick={() => { if (a && b) action.run(async () => { const r = await engine.call<{ changes: Change[] }>({ op: 'diff_inventories', before: a.extensions, after: b.extensions, beforeAt: a.confirmedAt }); setResult({ from: a.confirmedAt, to: b.at, changes: r.changes }); return undefined; }); }}>Compare lists</button></div>
    {action.result}
    {result && <div role="region" aria-label="Comparison"><p>{plural(result.changes.length, 'difference')} between {when(result.from)} and {when(result.to)}.</p>
      <ul className="timeline">{result.changes.map((c, i) => <li key={i}><p><strong>{CHANGE[c.kind]}</strong> {c.name}</p><p>{c.statement}</p><Deltas change={c} /></li>)}</ul>
      <Check label="Leave site names out of the file" checked={redact} onChange={setRedact} />
      <button type="button" onClick={() => { action.run(async () => {
        const patterns = [...new Set(result.changes.flatMap((c) => [...c.addedHosts, ...c.removedHosts]))];
        const hosts = redact ? (await readCatalogue((r) => engine.call(r), [], patterns)).hosts : null;
        saveFile(`browserguard-comparison-${fileDate()}.md`, 'text/markdown', comparisonMarkdown({ ...result, hosts })); return undefined;
      }); }}>Download comparison</button></div>}
  </section>;
}
