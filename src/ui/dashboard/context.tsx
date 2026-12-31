import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { Guard } from '../../background/guard.ts';
import { EngineClient, type WorkerLike } from '../../engine/client.ts';
import { type BrowserAdapter, createAdapter } from '../../platform/adapter.ts';
import { webext } from '../../platform/webext.ts';
import { type AccessCatalogue, readCatalogue } from '../../shared/access.ts';
import { announceChange, onChange, withDataLock } from '../../shared/channel.ts';
import type { Attempt, ChangeRecord, CoverageRecord, FindingRecord, PackageResult, Policy, PolicyProblem, PolicyResult, Review, SavedPackage, Snapshot, Status } from '../../shared/types.ts';
import { checkPackage } from '../../store/backup.ts';
import { isMainStore } from '../../store/identity.ts';
import { openDatabase, Store } from '../../store/store.ts';
import { ask, type Message } from '../request.ts';

export interface Data {
  status: Status; snapshot: Snapshot | null; snapshots: Snapshot[]; changes: ChangeRecord[]; coverage: CoverageRecord[]; findings: FindingRecord[];
  reviews: Map<string, Review>; policies: Policy[]; policyResults: PolicyResult[]; policyProblems: PolicyProblem[]; packages: SavedPackage[]; access: AccessCatalogue;
}
export interface Reading {
  progress: { name: string; done: number; total: number } | null; failures: { name: string; message: string }[]; finished: string;
  start: (files: File[]) => void; cancel: () => void;
}
export interface App {
  data: Data; /** Why the shown data may be old. */ problem: string | null;
  /** Reading files goes on while the person visits other sections. */ reading: Reading; store: Store; engine: EngineClient; adapter: BrowserAdapter;
  /** Reads the list in this page, which always has the access that the browser granted. */
  refresh: () => Promise<Attempt>;
  send: <T = unknown>(request: Message) => Promise<T>;
  reload: () => Promise<void>;
  /** Runs a change to stored data, then tells every BrowserGuard page about it. */
  change: (work: () => Promise<unknown>) => Promise<void>;
}
const MAX_FILE = 20 * 1024 * 1024;
const reason = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback);
const clock = () => Date.now();
const Context = createContext<App | null>(null);
export function useApp(): App {
  const app = useContext(Context);
  if (!app) throw new Error('No application data.');
  return app;
}

const sendRequest = <T,>(request: Message): Promise<T> => ask<T>((m) => webext().runtime.sendMessage(m), request);

async function load(store: Store, engine: EngineClient, previous: Data | null): Promise<Data> {
  const [status, snapshots, changes, coverage, findings, reviews, policies, policyResults, policyProblems, packages] = await Promise.all([
    sendRequest<Status>({ op: 'status' }), store.snapshots(), store.changes(), store.coverage(), store.findings(), store.reviews(), store.policies(), store.meta<PolicyResult[]>('policyResults'), store.meta<PolicyProblem[]>('policyProblems'), store.packages(),
  ]);
  const snapshot = snapshots[0] ?? null;
  const names = new Set<string>(); const hosts = new Set<string>();
  for (const e of snapshot?.extensions ?? []) {
    for (const p of [...(e.permissions ?? []), ...(e.lastKnown?.permissions ?? [])]) { names.add(p); if (p.includes('://')) hosts.add(p); }
    for (const h of [...(e.hostPermissions ?? []), ...(e.lastKnown?.hostPermissions ?? [])]) hosts.add(h);
  }
  for (const c of changes) for (const h of [...c.addedHosts, ...c.removedHosts]) hosts.add(h);
  for (const p of packages) for (const n of [...(p.report.manifest?.permissions.required ?? []), ...(p.report.manifest?.permissions.optional ?? [])]) names.add(n);
  const known = previous?.access;
  const complete = known && [...names].every((n) => known.permissions.has(n)) && [...hosts].every((h) => known.hosts.has(h));
  const access = complete ? known : await readCatalogue((r) => engine.call(r), [...names], [...hosts]);
  return { status, snapshot, snapshots, changes, coverage, findings, policies, packages, access, policyResults: policyResults ?? [], policyProblems: policyProblems ?? [], reviews: new Map(reviews.map((r) => [r.findingId, r])) };
}

export function AppProvider({ children, loading, failed }: { children: ReactNode; loading: ReactNode; failed: (message: string) => ReactNode }) {
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [parts, setParts] = useState<{ store: Store; engine: EngineClient; adapter: BrowserAdapter } | null>(null);
  const turn = useRef(0);
  /** Also kept outside React state, so that a reload can reuse the access catalogue. */
  const latest = useRef<Data | null>(null);

  useEffect(() => {
    const api = webext();
    const engine = new EngineClient(() => new Worker(api.runtime.getURL('engine-worker.js')) as unknown as WorkerLike);
    let store: Store | null = null;
    let left = false;
    const fail = (e: unknown) => { setError(reason(e, 'The stored data could not be opened.')); };
    openDatabase().then(async (db) => {
      const opened = new Store(db);
      // The background service marks the main database before it answers.
      await sendRequest({ op: 'status' });
      const main = await isMainStore(opened, api.storage.local);
      if (left) { db.close(); return; }
      if (!main) { db.close(); throw new Error('This tab keeps its data apart from the rest of BrowserGuard, as container tabs and private windows do. Open BrowserGuard in a normal tab.'); }
      db.addEventListener('versionchange', () => { setError('BrowserGuard was updated. Reload this page.'); });
      store = opened;
      setParts({ store: opened, engine, adapter: createAdapter(api, __TARGET__) });
    }).catch(fail);
    return () => { left = true; engine.dispose(); store?.close(); };
  }, []);

  const reload = useCallback(async () => {
    if (!parts) return;
    const mine = ++turn.current;
    const next = await load(parts.store, parts.engine, latest.current);
    // A slower, older read must not replace a newer one.
    if (mine === turn.current) { latest.current = next; setData(next); setProblem(null); }
  }, [parts]);

  useEffect(() => {
    if (!parts) return;
    const refresh = () => { reload().catch((e: unknown) => { const text = reason(e, 'The data could not be read.'); if (latest.current) setProblem(text); else setError(text); }); };
    refresh();
    const stop = onChange(refresh);
    parts.adapter.onPermissionsChanged(refresh);
    return stop;
  }, [parts, reload]);

  const guard = useMemo(() => {
    if (!parts) return null;
    const { local, session } = webext().storage;
    return new Guard({ adapter: parts.adapter, store: parts.store, local, session, engine: (r) => parts.engine.call(r), now: clock, changed: announceChange, lock: withDataLock });
  }, [parts]);
  const change = useCallback(async (work: () => Promise<unknown>) => { await work(); announceChange(); await reload(); }, [reload]);
  const refresh = useCallback(async () => { if (!guard) throw new Error('The data is not open yet.'); const r = await guard.refresh('manual'); await reload(); return r; }, [guard, reload]);

  const [files, setFiles] = useState<Pick<Reading, 'progress' | 'failures' | 'finished'>>({ progress: null, failures: [], finished: '' });
  const control = useRef<AbortController | null>(null);
  const start = useCallback((chosen: File[]) => {
    if (!parts || control.current) return;
    const { store, engine } = parts;
    const mine = new AbortController();
    control.current = mine;
    const failures: Reading['failures'] = [];
    let done = 0;
    const show = (progress: Reading['progress']) => { setFiles({ progress, failures: [...failures], finished: '' }); };
    const read = async (file: File) => {
      show({ name: file.name, done: 0, total: 0 });
      if (file.size > MAX_FILE) throw new Error('The file is larger than the 20 MB limit.');
      const result = /\.json$/i.test(file.name)
        ? await engine.call<PackageResult>({ op: 'analyze_manifest', fileName: file.name, text: await file.text() })
        : await engine.analyzePackage<PackageResult>(await file.arrayBuffer(), file.name, { signal: mine.signal, onProgress: (n, total) => { show({ name: file.name, done: n, total }); } });
      const saved = checkPackage({ ...result, sha256: result.report.sha256, savedAt: Date.now() });
      await change(() => store.savePackage(saved));
      done++;
    };
    void (async () => {
      for (const file of chosen.slice(0, 10)) {
        if (mine.signal.aborted) break;
        try { await read(file); } catch (e) { failures.push({ name: file.name, message: reason(e, 'Unknown problem.') }); }
      }
      if (chosen.length > 10) failures.push({ name: `${chosen.length - 10} more`, message: 'Only 10 files are read at a time.' });
      control.current = null;
      setFiles({ progress: null, failures, finished: done === 0 ? '' : done === 1 ? '1 file analyzed' : `${done} files analyzed` });
    })();
  }, [parts, change]);
  const cancel = useCallback(() => { control.current?.abort(); }, []);

  // Asking less often than the browser's idle limit lets the old background context stop.
  const pending = data?.status.monitoring.pending === true;
  useEffect(() => {
    if (!pending) return;
    const timer = setInterval(() => { reload().catch(() => undefined); }, 40_000);
    return () => { clearInterval(timer); };
  }, [pending, reload]);

  useEffect(() => { if (data) document.documentElement.dataset.theme = data.status.prefs.theme; }, [data]);
  if (error) return failed(error);
  return parts && data ? <Context value={{ ...parts, data, problem, reading: { ...files, start, cancel }, send: sendRequest, reload, change, refresh }}>{children}</Context> : loading;
}
