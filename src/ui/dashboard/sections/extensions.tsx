import { useMemo, useState } from 'react';
import { noteKey } from '../../../shared/access.ts';
import type { ExtensionRecord } from '../../../shared/types.ts';
import { BREADTH, CHANGE, when } from '../../../shared/words.ts';
import { Codes, Empty, Field, Notice, Page, Priority, Select, useAction } from '../../components/parts.tsx';
import { type Data, useApp } from '../context.tsx';
import { extensionLink, Freshness, NoList, reach, reachText, RefreshButton } from './shared.tsx';

const INSTALL: Record<string, string> = { normal: 'By you or a store', development: 'From a developer folder', sideload: 'By other software', admin: 'By an administrator', other: 'Another way' };

export function Extensions({ item }: { item: string | null }) {
  const { data } = useApp();
  const [query, setQuery] = useState('');
  const [state, setState] = useState('all');
  const [access, setAccess] = useState('all');
  const [install, setInstall] = useState('all');
  const list = data.snapshot?.extensions;
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (list ?? []).filter((e) => (!q || [e.name, e.id, e.description, ...(e.permissions ?? []), ...(e.hostPermissions ?? [])].some((t) => t.toLowerCase().includes(q)))
      && (state === 'all' || (state === 'on') === e.enabled) && (access === 'all' || reach(e, data) === (access === 'none' ? null : access)) && (install === 'all' || e.installType === install)).sort((a, b) => a.name.localeCompare(b.name));
  }, [list, query, state, access, install, data]);
  if (item !== null) return <Detail id={item} />;
  return <Page title="Extensions" intro="Everything your browser lists, with the access it reports for each item." actions={<RefreshButton />}>
    {!list ? <NoList /> : <>
      <Freshness />
      <div className="filters">
        <Field label="Search extensions">{(p) => <input {...p} type="search" value={query} onChange={(e) => { setQuery(e.target.value); }} />}</Field>
        <Select label="State" value={state} onChange={setState} options={[['all', 'On and off'], ['on', 'On'], ['off', 'Off']]} />
        <Select label="Site access" value={access} onChange={setAccess} options={[['all', 'Any'], ['all_sites', BREADTH.all_sites], ['broad_suffix', BREADTH.broad_suffix], ['domain_and_subdomains', BREADTH.domain_and_subdomains], ['single_host', BREADTH.single_host], ['none', 'None reported'], ['unknown', 'Not reported']]} />
        <Select label="Installed" value={install} onChange={setInstall} options={[['all', 'Any way'], ...Object.entries(INSTALL)]} />
      </div>
      {rows.length === 0 ? <Empty title="No extension matches"><p>Change the search or the filters.</p></Empty> : <div className="scroll" tabIndex={0} role="region" aria-label="Extension list"><table>
        <thead><tr><th scope="col">Name</th><th scope="col">State</th><th scope="col">Site access</th><th scope="col">Permissions</th><th scope="col">Version</th></tr></thead>
        <tbody>{rows.map((e) => <tr key={e.id}><th scope="row"><a href={extensionLink(e.id)}>{e.name}</a>{e.isSelf && <span className="sub">This extension</span>}{e.type === 'theme' && <span className="sub">Theme</span>}</th><td>{e.enabled ? 'On' : 'Off'}</td><td>{reachText(reach(e, data))}</td><td>{e.permissions === null ? 'Not reported' : e.permissions.length}</td><td>{e.version}</td></tr>)}</tbody>
      </table></div>}
      <Limits data={data} />
    </>}
  </Page>;
}
export const Limits = ({ data }: { data: Data }) => <section><h2>Limits of this list</h2><ul className="plain">{data.snapshot?.limitations.map((l) => <li key={l.code}>{l.detail}</li>)}</ul></section>;

function Detail({ id }: { id: string }) {
  const { data } = useApp();
  const current = data.snapshot?.extensions.find((e) => e.id === id);
  const older = current ? null : data.snapshots.find((s) => s.extensions.some((e) => e.id === id));
  const e = current ?? older?.extensions.find((x) => x.id === id);
  if (!e) return <Page title="Extensions" intro="This item is not in any stored list."><p><a href="#/extensions">Back to all extensions</a></p></Page>;
  const findings = data.findings.filter((f) => f.active && f.finding.subject.kind === 'extension' && f.finding.subject.id === id);
  const changes = data.changes.filter((c) => c.extensionId === id);
  const known = e.permissions === null || e.hostPermissions === null ? e.lastKnown : null;
  const facts: [string, string][] = [['State', e.enabled ? 'On' : `Off${e.disabledReason && e.disabledReason !== 'unknown' ? ` (${e.disabledReason.replace(/_/g, ' ')})` : ''}`], ['Version', e.versionName ?? e.version], ['Type', e.type.replace(/_/g, ' ')], ['Installed', e.installType ? INSTALL[e.installType] ?? e.installType : 'Not reported'], ['Updates from', e.updateOrigin ?? 'Not reported'], ['Homepage', e.homepageOrigin ?? 'Not reported'], ['Can be turned off by you', e.mayDisable === null ? 'Not reported' : e.mayDisable ? 'Yes' : 'No'], ['Identifier', e.id]];
  return <Page title={e.name} intro={e.description || 'The extension gives no description.'} actions={<a className="button" href="#/extensions">All extensions</a>}>
    {current ? <Freshness /> : <Notice tone="warn">This item is not in the newest list. The details are from {when(older?.confirmedAt)}.</Notice>}
    <section><h2>Site access: {reachText(reach(e, data))}</h2>
      <p><strong className="tag observed">Observed</strong> Reported by the browser. Sites that the extension reaches through content scripts are not included.</p>
      <Codes values={e.hostPermissions} none="No site access reported" />
    </section>
    <section><h2>Permissions</h2><PermissionTable names={e.permissions} data={data} /></section>
    {known && <section><h2>Last known access</h2><p>From {when(known.at)}, when the browser still reported it. It may have changed since.</p><Codes values={[...known.permissions, ...known.hostPermissions]} /></section>}
    {e.browserWarnings && e.browserWarnings.length > 0 && <section><h2>What the browser warns about</h2><ul className="plain">{e.browserWarnings.map((w) => <li key={w}>{w}</li>)}</ul></section>}
    <section><h2>Findings</h2>{findings.length === 0 ? <p>No active findings for this item.</p> : <ul className="rows">{findings.map((f) => <li key={f.id}><a href={`#/findings/${encodeURIComponent(f.id)}`}>{f.finding.title}</a><Priority level={f.finding.severity} /></li>)}</ul>}</section>
    <section><h2>Changes</h2>{changes.length === 0 ? <p>No changes recorded.</p> : <ul className="rows">{changes.map((c) => <li key={c.id}><span>{CHANGE[c.kind]}</span><span className="sub">{c.statement}</span><time>{when(c.at)}</time></li>)}</ul>}</section>
    <section><h2>Details</h2><dl className="facts">{facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl></section>
    <Note extension={e} />
    <p><a href={`#/access/${encodeURIComponent(`extension:${e.id}`)}`}>See access relationships</a></p>
  </Page>;
}

export function PermissionTable({ names, data }: { names: readonly string[] | null; data: Data }) {
  if (names === null) return <p>The browser did not report permissions for this item. That does not mean it has none.</p>;
  if (names.length === 0) return <p>No permissions reported.</p>;
  return <ul className="powers">{names.map((n) => { const i = data.access.permissions.get(n); return <li key={n}><code>{n}</code><span>{i?.capability ?? 'BrowserGuard does not know this permission.'}</span></li>; })}</ul>;
}

function Note({ extension }: { extension: ExtensionRecord }) {
  const { data, store, change } = useApp();
  const saved = data.reviews.get(noteKey(extension.id))?.note ?? '';
  const [note, setNote] = useState(saved);
  const action = useAction();
  return <section><h2>Your note</h2>
    <Field label="Your note" hint="Stored on this device. Reports leave notes out unless you include them.">{(p) => <textarea {...p} rows={3} maxLength={4000} value={note} onChange={(e) => { setNote(e.target.value); }} />}</Field>
    <div className="actions"><button type="button" disabled={action.busy || note === saved} onClick={() => { action.run(async () => { await change(() => store.saveReview({ findingId: noteKey(extension.id), status: 'open', note, reason: '', acceptedUntil: null }, Date.now())); return 'Note saved'; }); }}>Save note</button>{action.result}</div>
  </section>;
}
