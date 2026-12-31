import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { webext } from '../../platform/webext.ts';
import { onChange } from '../../shared/channel.ts';
import type { Response } from '../../shared/messages.ts';
import type { Status } from '../../shared/types.ts';
import { when } from '../../shared/words.ts';

async function ask<T>(op: 'status' | 'refresh'): Promise<T> {
  const r = (await webext().runtime.sendMessage({ v: 1, op })) as Response<T> | undefined;
  if (!r?.ok) throw new Error(r?.message ?? 'BrowserGuard did not answer.');
  return r.value;
}

function Popup() {
  const [status, setStatus] = useState<Status | null>(null);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let left = false;
    const load = () => { ask<Status>('status').then((s) => { if (!left) { setStatus(s); document.documentElement.dataset.theme = s.prefs.theme; } }, (e: unknown) => { if (!left) setMessage(e instanceof Error ? e.message : 'The status could not be read.'); }); };
    load();
    const stop = onChange(load);
    return () => { left = true; stop(); };
  }, []);
  const refresh = () => {
    setBusy(true); setMessage('');
    ask<{ status: string; message: string }>('refresh').then((r) => { setMessage(r.status === 'ok' ? 'List refreshed' : r.message); }, (e: unknown) => { setMessage(e instanceof Error ? e.message : 'The refresh failed.'); }).finally(() => { setBusy(false); });
  };
  const open = (hash = '') => <a className="button primary" href={`dashboard.html${hash}`} target="_blank" rel="noopener">{hash ? 'Open permission center' : 'Open dashboard'}</a>;
  const access = status && (status.permissions.management === 'granted' || status.permissions.management === 'mandatory');
  return <main>
    <h1><img src="icons/icon-32.png" alt="" width="20" height="20" />BrowserGuard</h1>
    {status && <>
      {status.lastAssessment === null ? <p>{access ? 'Refresh the list to make the first assessment.' : 'Extension access is off, so there is no extension list yet.'}</p> : <dl>
        <div><dt>Other extensions</dt><dd>{status.counts.extensions}, {status.counts.enabled} on</dd></div>
        <div className={status.counts.review > 0 ? 'attention' : ''}><dt>Findings that need your review</dt><dd>{status.counts.review}</dd></div>
        <div><dt>Changes in 7 days</dt><dd>{status.counts.recentChanges}</dd></div>
        <div><dt>Last list</dt><dd>{when(status.lastAssessment)}</dd></div>
      </dl>}
      {status.lastAssessment !== null && !access && <p className="warn">Extension access is off. These numbers are not up to date.</p>}
      <p className="muted">Monitoring is {status.monitoring.effective ? 'on' : status.monitoring.enabled ? 'paused' : 'off'}.</p>
      <div className="actions">{access ? <>{open()}<button type="button" disabled={busy} onClick={refresh}>Refresh</button></> : <>{open('#/permission-center')}{status.lastAssessment !== null && open()}</>}</div>
    </>}
    <p role="status">{message || (!status ? 'Reading status.' : '')}</p>
  </main>;
}
const root = document.getElementById('root');
if (root) createRoot(root).render(<Popup />);
