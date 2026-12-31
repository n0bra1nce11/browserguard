import { useState } from 'react';
import { webext } from '../../../platform/webext.ts';
import { withDataLock } from '../../../shared/channel.ts';
import type { Settings as Values } from '../../../shared/messages.ts';
import { DEFAULTS } from '../../../shared/prefs.ts';
import { when } from '../../../shared/words.ts';
import { type Backup, MAX_BACKUP_BYTES, parseBackup, writeBackup } from '../../../store/backup.ts';
import { Check, Confirm, FilePicker, fileDate, Page, plural, saveFile, Select, useAction } from '../../components/parts.tsx';
import { useApp } from '../context.tsx';
import { usable } from './shared.tsx';

export function Settings() {
  const { data, send, reload, store, change } = useApp();
  const { prefs, permissions } = data.status;
  const [incoming, setIncoming] = useState<Backup | null>(null);
  const [erasing, setErasing] = useState(false);
  const look = useAction(); const watch = useAction(); const keep = useAction(); const files = useAction(); const erased = useAction();
  const set = (action: ReturnType<typeof useAction>, values: Values) => { action.run(async () => { await send({ op: 'settings', values }); await reload(); return 'Saved'; }); };
  const restore = (backup: Backup) => { files.run(async () => { await change(() => withDataLock(() => store.restore(backup, { now: Date.now(), monitoring: prefs.monitoring })));
    // Today's rules decide, and restored policies are checked again.
    await send({ op: 'reassess' }); await reload(); return 'Backup restored'; }); };
  const erase = () => { erased.run(async () => {
    await send({ op: 'monitoring', enabled: false });
    await change(() => withDataLock(() => store.clearAll()));
    await webext().storage.local.remove(['prefs', 'lastSeen']);
    await reload();
    return 'All data was deleted';
  }); };
  return <Page title="Settings" intro="All settings and data stay in this browser profile.">
    <section><h2>Appearance</h2><Select label="Theme" value={prefs.theme} onChange={(theme) => { set(look, { theme }); }} options={[['system', 'Same as the system'], ['light', 'Light'], ['dark', 'Dark']]} />{look.result}</section>
    <section><h2>Monitoring</h2>
      <Select label="Check on a schedule" hint={usable(permissions.alarms) ? 'Used while monitoring is on and the browser runs.' : 'Needs scheduled checks. Turn them on in the permission center.'} value={prefs.intervalMinutes} onChange={(intervalMinutes) => { set(watch, { intervalMinutes }); }} options={[[15, 'Every 15 minutes'], [60, 'Every hour'], [240, 'Every 4 hours'], [1440, 'Once a day']]} />
      <Check label="Show a notification for new high and medium priority findings" checked={prefs.notify} onChange={(notify) => { set(watch, { notify }); }} />
      {prefs.notify && !usable(permissions.notifications) && <p className="muted">Notifications are not allowed yet. <a href="#/permission-center">Open permission center</a></p>}{watch.result}
    </section>
    <section><h2>Keep data</h2><div className="filters">
      <Select label="Keep history for" value={prefs.retentionDays} onChange={(retentionDays) => { set(keep, { retentionDays }); }} options={[[30, '30 days'], [90, '90 days'], [180, '180 days'], [365, '1 year']]} />
      <Select label="Stored lists" value={prefs.maxSnapshots} onChange={(maxSnapshots) => { set(keep, { maxSnapshots }); }} options={[[25, 'Up to 25'], [100, 'Up to 100'], [250, 'Up to 250']]} /></div>
      <p className="muted">Older data is removed at the next refresh. The newest list always stays. Now stored: {plural(data.snapshots.length, 'list')}, {plural(data.changes.length, 'change')}, {plural(data.packages.length, 'file analysis', 'file analyses')}.</p>{keep.result}</section>
    <section><h2>Backup</h2><p>A backup holds everything, including site names, identifiers and notes. It is not encrypted, so keep it in a safe place.</p>
      <div className="actions"><button type="button" onClick={() => { files.run(async () => { const at = Date.now(); saveFile(`browserguard-backup-${fileDate(at)}.json`, 'application/json', writeBackup(await withDataLock(() => store.dump()), at)); return 'Backup created'; }); }}>Download backup</button></div>
      <FilePicker label="Choose a backup file" accept=".json" onFiles={([file]) => { if (file) files.run(async () => {
        try { if (file.size > MAX_BACKUP_BYTES) throw new Error(`The file is larger than ${MAX_BACKUP_BYTES / 1048576} MB.`); setIncoming(parseBackup(await file.text())); return undefined; } catch (e) { throw new Error(`The backup was not restored. ${e instanceof Error ? e.message : ''}`); }
      }); }} />{files.result}
    </section>
    <section><h2>Delete data</h2><p>Removes lists, history, findings, notes, policies, file analyses and settings from this browser. Permissions stay as they are.</p>
      <button type="button" className="danger" onClick={() => { setErasing(true); }}>Delete all data</button>{erased.result}</section>
    <Confirm open={erasing} title="Delete all BrowserGuard data?" action="Delete everything" onClose={() => { setErasing(false); }} onConfirm={() => { setErasing(false); erase(); }}><p>This stops monitoring, returns settings to their defaults (theme: {DEFAULTS.theme}) and cannot be undone. Download a backup first if you may need the data.</p></Confirm>
    <Confirm open={incoming !== null} title="Restore this backup?" action="Replace all data" onClose={() => { setIncoming(null); }} onConfirm={() => { const b = incoming; setIncoming(null); if (b) restore(b); }}>
      <p>From {when(incoming?.createdAt)}, with {plural(incoming?.data.snapshots.length ?? 0, 'list')}, {plural(incoming?.data.changes.length ?? 0, 'change')} and {plural(incoming?.data.policies.length ?? 0, 'policy', 'policies')}.</p><p>It replaces everything stored now. The next refresh becomes a new starting point, so old differences are not reported as new.</p></Confirm>
  </Page>;
}
