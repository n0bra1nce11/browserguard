import type { ReactNode } from 'react';
import type { ExtensionRecord } from '../../../shared/types.ts';
import { Page } from '../../components/parts.tsx';
import { useApp } from '../context.tsx';
import { extensionLink, Freshness, reach, RefreshButton } from './shared.tsx';

export function Posture() {
  const { data } = useApp();
  const list = data.snapshot?.extensions.filter((e) => e.type !== 'theme' && !e.isSelf);
  const on = list?.filter((e) => e.enabled) ?? [];
  const broad = on.filter((e) => ['all_sites', 'broad_suffix'].includes(String(reach(e, data))));
  const sensitive = on.filter((e) => e.permissions?.some((p) => data.access.permissions.get(p)?.sensitivity === 'high'));
  const checks: [string, ExtensionRecord[], string][] = [
    ['Enabled, with access to every website or a large group', broad, 'Check that each one needs it.'],
    ['Enabled, with highly sensitive permissions', sensitive, 'Check that each permission fits the purpose.'],
    ['Both of the above', sensitive.filter((e) => broad.includes(e)), 'These have the widest possible access.'],
    ['Installed by other software', on.filter((e) => e.installType === 'sideload'), 'Check that you wanted them.'],
    ['Running from a developer folder', on.filter((e) => e.installType === 'development'), 'They skip store review and updates.'],
    ['Installed by an administrator', on.filter((e) => e.installType === 'admin'), 'Your organization controls them.'],
    ['Turned off, but still installed', list?.filter((e) => !e.enabled) ?? [], 'Remove the ones that you no longer need.'],
  ];
  const own = data.status.permissions;
  const word = { granted: 'On, by your choice', not_granted: 'Off', mandatory: 'Always on in this browser', unsupported: 'Not supported' };
  const facts: [string, ReactNode][] = [['Extension access', word[own.management]], ['Notifications', word[own.notifications]], ['Scheduled checks', word[own.alarms]], ['Website access', 'None. BrowserGuard cannot ask for it.']];
  return <Page title="Browser security posture" intro="A summary of extension exposure in this browser. It covers what an extension is allowed to see, and names what it cannot." actions={<RefreshButton />}>
    <section><h2>Extension exposure</h2>{!list ? <p>Unknown. No extension list was collected yet.</p> : <><Freshness />
      <div className="scroll" tabIndex={0} role="region" aria-label="Extension exposure"><table><thead><tr><th scope="col">Condition</th><th scope="col">Extensions</th><th scope="col">What to do</th></tr></thead><tbody>{checks.map(([label, hits, advice]) => <tr key={label}><th scope="row">{label}</th><td>{hits.length === 0 ? 'None reported' : <ul className="inline">{hits.map((e) => <li key={e.id}><a href={extensionLink(e.id)}>{e.name}</a></li>)}</ul>}</td><td>{hits.length > 0 ? advice : ''}</td></tr>)}</tbody></table></div>
      {on.some((e) => e.permissions === null || e.hostPermissions === null) && <p className="muted">Some extensions did not report their access. They are not counted above.</p>}</>}</section>
    <section><h2>Your policies</h2><PolicyResults /></section>
    <section><h2>BrowserGuard's own access</h2><dl className="facts">{facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl><p><a href="#/permission-center">Change this in the permission center</a></p></section>
    <section><h2>Cannot be checked</h2><p>These stay unknown. BrowserGuard does not guess, and a missing check is not a good result.</p><ul className="plain">
      <li>Safe Browsing, password, privacy and update settings of the browser. Reading them needs permissions that BrowserGuard does not request.</li><li>Whether the browser itself is up to date.</li><li>What extensions, websites or other programs actually did.</li>
      {data.status.capabilities.filter((c) => c.status === 'unsupported').map((c) => <li key={c.id}>{c.label}. {c.note}</li>)}</ul></section>
  </Page>;
}

export function PolicyResults() {
  const { data } = useApp();
  const active = data.policies.filter((p) => p.enabled);
  if (active.length === 0) return <p>No policy is active. <a href="#/policies">Write one</a> to check your extensions against your own rules.</p>;
  return <ul className="rows">{active.map((p) => { const r = data.policyResults.filter((x) => x.policyId === p.id); const sum = (k: 'mismatches' | 'excepted' | 'passes' | 'unknown') => r.reduce((n, x) => n + x[k], 0); return <li key={p.id}><a href="#/policies">{p.name}</a><span className="sub">{data.policyProblems.some((x) => x.policyId === p.id) ? 'Not applied, because it is not valid' : r.length === 0 ? 'Not evaluated yet' : `${sum('mismatches')} ${sum('mismatches') === 1 ? 'does' : 'do'} not match, ${sum('excepted') > 0 ? `${sum('excepted')} covered by an exception, ` : ''}${sum('passes')} pass, ${sum('unknown')} unknown`}</span></li>; })}</ul>;
}
