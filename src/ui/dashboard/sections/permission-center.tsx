import type { ReactNode } from 'react';
import type { OptionalPermission, PermissionStatus } from '../../../shared/types.ts';
import { when } from '../../../shared/words.ts';
import { Notice, Page, useAction } from '../../components/parts.tsx';
import { useApp } from '../context.tsx';
import { hasAccess, usable } from './shared.tsx';

const ITEMS: { id: OptionalPermission; name: string; lower: string; why: string; access: string; enables: string; after: string }[] = [
  { id: 'management', name: 'Extension access', lower: 'extension access', why: 'The browser only gives the list of installed extensions to an extension that has this permission.',
    access: 'Names, versions, state, reported permissions and site access of your installed extensions and themes. The browser may describe it as managing extensions, because the same permission also covers turning them on or off. BrowserGuard contains no code that does that.',
    enables: 'The extension list, permission overview, findings, policies, history and monitoring.', after: 'File analysis, stored history, reports and settings. The stored list is no longer updated.' },
  { id: 'notifications', name: 'Notifications', lower: 'notifications', why: 'To tell you about new findings while the dashboard is closed.', access: 'Nothing. It only lets BrowserGuard show a message. Messages never name an extension.', enables: 'The notification choice in Settings.', after: 'Everything else.' },
  { id: 'alarms', name: 'Scheduled checks', lower: 'scheduled checks', why: 'The browser stops idle extensions. A timer wakes BrowserGuard to compare the list again.', access: 'Nothing. It is only a timer.', enables: 'Regular checks while monitoring is on. They find changes that no browser event reported.', after: 'Everything else. Monitoring then relies on browser events.' },
];
const STATE: Record<PermissionStatus, string> = { granted: 'on', not_granted: 'off', mandatory: 'always on', unsupported: 'not supported here' };

export function PermissionCenter() {
  const { data } = useApp();
  return <Page title="Permission center" intro="BrowserGuard starts without access to your extensions. You decide here what it may use, and you can take it back at any time.">
    {ITEMS.map((item) => <Permission key={item.id} item={item} />)}
    <Monitoring />
    <section><h2>Never requested</h2><p>BrowserGuard does not ask for browsing history, cookies, website access, the clipboard, passwords, downloads, web requests, debugging or programs outside the browser. Its package contains no request for them.</p>
      <p>Local storage is always on. BrowserGuard needs it to keep your settings and history on this device.</p></section>
    <section><h2>What works in {data.status.browser.name}</h2><div className="scroll" tabIndex={0} role="region" aria-label="Browser capabilities"><table>
      <thead><tr><th scope="col">Capability</th><th scope="col">State</th><th scope="col">Note</th></tr></thead>
      <tbody>{data.status.capabilities.map((c) => <tr key={c.id}><th scope="row">{c.label}</th><td>{{ available: 'Available', needs_permission: 'Needs permission', unsupported: 'Not possible' }[c.status]}</td><td>{c.note}</td></tr>)}</tbody>
    </table></div></section>
  </Page>;
}

function Permission({ item }: { item: (typeof ITEMS)[number] }) {
  const { data, adapter, reload } = useApp();
  const state = data.status.permissions[item.id];
  const action = useAction();
  const facts: [string, ReactNode][] = [['Why it is needed', item.why], ['What becomes accessible', item.access], ['What it turns on', item.enables], ['How to take it back', state === 'mandatory' ? 'Your browser does not allow this permission to be optional. Removing BrowserGuard removes it.' : 'Use the button here, or the extension page of your browser.'], ['What still works without it', item.after]];
  return <section className="permission"><h2>{item.name} {item.id === 'management' ? 'is' : 'are'} {STATE[state]}</h2>
    <dl className="facts">{facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
    <div className="actions">
      {/* The browser only shows its question directly after a click, so nothing may be awaited first. */}
      {state === 'not_granted' && <button type="button" className="primary" disabled={action.busy} onClick={() => { const answer = adapter.request(item.id); action.run(async () => { const yes = await answer; await reload(); return yes ? `${item.name} turned on` : 'You did not allow it. Nothing changed.'; }); }}>Turn on {item.lower}</button>}
      {state === 'granted' && <button type="button" disabled={action.busy} onClick={() => { action.run(async () => { const gone = await adapter.revoke(item.id); await reload(); if (!gone) throw new Error('The browser did not remove the permission.'); return `${item.name} turned off`; }); }}>Turn off {item.lower}</button>}
      {action.result}
    </div>
  </section>;
}

function Monitoring() {
  const { data, send, reload, refresh } = useApp();
  const { monitoring, permissions } = data.status;
  const action = useAction();
  const set = (enabled: boolean) => { action.run(async () => { await send({ op: 'monitoring', enabled }); 
    if (enabled) { const r = await refresh(); if (r.status !== 'ok') throw new Error(`Monitoring is on, but the first check failed. ${r.message}`); }
    await reload(); return undefined; }); };
  return <section className="permission"><h2>Monitoring is {monitoring.effective ? 'on' : monitoring.enabled ? 'paused' : 'off'}</h2>
    <p>When it is on, BrowserGuard updates the list by itself when an extension is installed, removed, turned on or turned off{usable(permissions.alarms) ? ', and on a schedule' : ''}. It keeps the history on this device. It never watches websites or what you do.</p>
    <p>It cannot see anything while the browser is closed or BrowserGuard is turned off. It shows those periods as gaps in the history.</p>
    {monitoring.enabled && !monitoring.effective && <Notice tone="warn">Monitoring is paused because extension access is off.</Notice>}
    {monitoring.pending && <Notice>Your browser passes the new access to the background service when that service restarts, usually within a minute while this page is open. Changes before then are still found by comparing lists.</Notice>}
    {monitoring.effective && <p>On since {when(monitoring.since)}.</p>}
    <div className="actions">
      {monitoring.enabled ? <button type="button" disabled={action.busy} onClick={() => { set(false); }}>Stop monitoring</button> : <button type="button" className="primary" disabled={action.busy || !hasAccess(data)} onClick={() => { set(true); }}>Start monitoring</button>}
      {!monitoring.enabled && !hasAccess(data) && <span className="muted">Turn on extension access first.</span>}
      {action.result}
    </div>
  </section>;
}
