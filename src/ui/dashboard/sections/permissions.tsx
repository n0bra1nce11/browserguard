import { useState } from 'react';
import type { Severity } from '../../../shared/types.ts';
import { Empty, Field, Page } from '../../components/parts.tsx';
import { useApp } from '../context.tsx';
import { extensionLink, Freshness, NoList, reach, reachText, RefreshButton } from './shared.tsx';

const RANK: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };
export function Permissions() {
  const { data } = useApp();
  const [query, setQuery] = useState('');
  const list = data.snapshot?.extensions.filter((e) => e.type !== 'theme') ?? [];
  const holders = new Map<string, { id: string; name: string }[]>();
  for (const e of list) for (const p of e.permissions ?? []) holders.set(p, [...(holders.get(p) ?? []), { id: e.id, name: e.name }]);
  const rank = (n: string) => RANK[data.access.permissions.get(n)?.sensitivity ?? 'info'];
  const q = query.trim().toLowerCase();
  const names = [...holders.keys()].filter((n) => !q || n.toLowerCase().includes(q) || data.access.permissions.get(n)?.capability?.toLowerCase().includes(q)).sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  const reaching = list.filter((e) => reach(e, data) !== null).sort((a, b) => a.name.localeCompare(b.name));
  return <Page title="Permissions" intro="What each permission makes possible, and which extensions hold it. The most sensitive ones come first." actions={<RefreshButton />}>
    {!data.snapshot ? <NoList /> : <>
      <Freshness />
      <Field label="Search permissions">{(p) => <input {...p} type="search" value={query} onChange={(e) => { setQuery(e.target.value); }} />}</Field>
      {names.length === 0 ? <Empty title="No permission matches" /> : <div className="scroll" tabIndex={0} role="region" aria-label="Permissions and holders"><table>
        <thead><tr><th scope="col">Permission</th><th scope="col">What it makes possible</th><th scope="col">Held by</th></tr></thead>
        <tbody>{names.map((n) => <tr key={n}><th scope="row"><code>{n}</code></th><td>{data.access.permissions.get(n)?.capability ?? 'BrowserGuard does not know this permission.'}</td><td><ul className="inline">{holders.get(n)?.map((h) => <li key={h.id}><a href={extensionLink(h.id)}>{h.name}</a></li>)}</ul></td></tr>)}</tbody>
      </table></div>}
      <section><h2>Site access</h2>
        {reaching.length === 0 ? <p>No extension reports site access.</p> : <ul className="rows">{reaching.map((e) => <li key={e.id}><a href={extensionLink(e.id)}>{e.name}</a><span className="sub">{reachText(reach(e, data))}</span></li>)}</ul>}
        <p className="muted">Holding a permission does not mean that it was used. Sites reached through content scripts are not reported by the browser.</p>
      </section>
    </>}
  </Page>;
}
