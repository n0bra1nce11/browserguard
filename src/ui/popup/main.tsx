import { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { webext } from '../../platform/webext.ts';
import { onChange } from '../../shared/channel.ts';
import type { Status } from '../../shared/types.ts';
import { when } from '../../shared/words.ts';
import { Icon } from '../components/icon.tsx';
import { ask } from '../request.ts';

const request = <T,>(op: 'status' | 'refresh'): Promise<T> => ask<T>((m) => webext().runtime.sendMessage(m), { op });

function Popup() {
  const [status, setStatus] = useState<Status | null>(null);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let left = false;
    const load = () => { request<Status>('status').then((s) => { if (!left) { setStatus(s); document.documentElement.dataset.theme = s.prefs.theme; } }, (e: unknown) => { if (!left) setMessage(e instanceof Error ? e.message : 'The status could not be read.'); }); };
    load();
    const stop = onChange(load);
    return () => { left = true; stop(); };
  }, []);
  const refresh = () => {
    setBusy(true); setMessage('');
    request<{ status: string; message: string }>('refresh').then((r) => { setMessage(r.status === 'ok' ? 'List refreshed' : r.message); }, (e: unknown) => { setMessage(e instanceof Error ? e.message : 'The refresh failed.'); }).finally(() => { setBusy(false); });
  };
  const open = (hash = '') => <a className="button primary" href={`dashboard.html${hash}`} target="_blank" rel="noopener">{hash ? 'Open permission center' : 'Open dashboard'}</a>;
  const access = status && (status.permissions.management === 'granted' || status.permissions.management === 'mandatory');
  return <main>
    <h1><img src="icons/icon-32.png" alt="" width="26" height="26" />BrowserGuard</h1>
    {status && <>
      {status.lastList === null ? <p>{access ? 'Refresh the list to make the first assessment.' : 'Extension access is off, so there is no extension list yet.'}</p> : <dl>
        <div className={status.counts.review > 0 ? 'attention' : ''}><dt>Findings that need your review</dt><dd>{status.counts.review}</dd></div>
        <div><dt>Other extensions</dt><dd>{status.counts.extensions}, {status.counts.enabled} on</dd></div>
        <div><dt>Changes in 7 days</dt><dd>{status.counts.recentChanges}</dd></div>
        <div><dt>Last list</dt><dd>{when(status.lastList)}</dd></div>
      </dl>}
      {access && status.lastAttempt && status.lastAttempt.status !== 'ok' && <p className="warn">The last check failed. {status.lastAttempt.message}</p>}
      {status.lastList !== null && !access && <p className="warn">Extension access is off. These numbers are not up to date.</p>}
      <p className="muted">Monitoring is {status.monitoring.effective ? 'on' : status.monitoring.enabled ? 'paused' : 'off'}.</p>
      <div className="actions">{access ? <>{open()}<button type="button" disabled={busy} onClick={refresh}><Icon name="refresh" />Refresh</button></> : <>{open('#/permission-center')}{status.lastList !== null && open()}</>}</div>
    </>}
    <p role="status">{message || (!status ? 'Reading status.' : '')}</p>
  </main>;
}
const root = document.getElementById('root');
if (root) createRoot(root).render(<Popup />);
