import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { Guard } from '../../background/guard.ts';
import { EngineClient, type WorkerLike } from '../../engine/client.ts';
import { type BrowserAdapter, createAdapter } from '../../platform/adapter.ts';
import { webext } from '../../platform/webext.ts';
import { type AccessCatalogue, readCatalogue } from '../../shared/access.ts';
import { announceChange, onChange, withDataLock } from '../../shared/channel.ts';
import type { Request, Response } from '../../shared/messages.ts';
import type { Attempt, ChangeRecord, CoverageRecord, FindingRecord, Policy, PolicyResult, Review, SavedPackage, Snapshot, Status } from '../../shared/types.ts';
import { openDatabase, Store } from '../../store/store.ts';

export interface Data {
  status: Status; snapshot: Snapshot | null; snapshots: Snapshot[]; changes: ChangeRecord[]; coverage: CoverageRecord[]; findings: FindingRecord[];
  reviews: Map<string, Review>; policies: Policy[]; policyResults: PolicyResult[]; packages: SavedPackage[]; access: AccessCatalogue;
}
type WithoutVersion<T> = T extends unknown ? Omit<T, 'v'> : never;
export interface App {
  data: Data; store: Store; engine: EngineClient; adapter: BrowserAdapter;
  /** Reads the list in this page, which always has the access that the browser granted. */
  refresh: () => Promise<Attempt>;
  send: <T = unknown>(request: WithoutVersion<Request>) => Promise<T>;
  reload: () => Promise<void>;
  /** Runs a change to stored data, then tells every BrowserGuard page about it. */
  change: (work: () => Promise<unknown>) => Promise<void>;
}
const clock = () => Date.now();
const Context = createContext<App | null>(null);
export function useApp(): App {
  const app = useContext(Context);
  if (!app) throw new Error('No application data.');
  return app;
}

export async function sendRequest<T>(request: WithoutVersion<Request>): Promise<T> {
  const r = (await webext().runtime.sendMessage({ v: 1, ...request })) as Response<T> | undefined;
  if (!r) throw new Error('The background service did not answer. Reload this page.');
  if (!r.ok) throw new Error(r.message);
  return r.value;
}

async function load(store: Store, engine: EngineClient, previous: Data | null): Promise<Data> {
  const [status, snapshots, changes, coverage, findings, reviews, policies, policyResults, packages] = await Promise.all([
    sendRequest<Status>({ op: 'status' }), store.snapshots(), store.changes(), store.coverage(), store.findings(), store.reviews(), store.policies(), store.meta<PolicyResult[]>('policyResults'), store.packages(),
  ]);
  const snapshot = snapshots[0] ?? null;
  const names = new Set<string>(); const hosts = new Set<string>();
  for (const e of snapshot?.extensions ?? []) {
    for (const p of [...(e.permissions ?? []), ...(e.lastKnown?.permissions ?? [])]) names.add(p);
    for (const h of [...(e.hostPermissions ?? []), ...(e.lastKnown?.hostPermissions ?? [])]) hosts.add(h);
  }
  for (const p of packages) for (const n of [...(p.report.manifest?.permissions.required ?? []), ...(p.report.manifest?.permissions.optional ?? [])]) names.add(n);
  const known = previous?.access;
  const complete = known && [...names].every((n) => known.permissions.has(n)) && [...hosts].every((h) => known.hosts.has(h));
  const access = complete ? known : await readCatalogue((r) => engine.call(r), [...names], [...hosts]);
  return { status, snapshot, snapshots, changes, coverage, findings, policies, packages, access, policyResults: policyResults ?? [], reviews: new Map(reviews.map((r) => [r.findingId, r])) };
}

export function AppProvider({ children, loading, failed }: { children: ReactNode; loading: ReactNode; failed: (message: string) => ReactNode }) {
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [parts, setParts] = useState<{ store: Store; engine: EngineClient; adapter: BrowserAdapter } | null>(null);
  const turn = useRef(0);
  /** Also kept outside React state, so that a reload can reuse the access catalogue. */
  const latest = useRef<Data | null>(null);

  useEffect(() => {
    const api = webext();
    const engine = new EngineClient(() => new Worker(api.runtime.getURL('engine-worker.js')) as unknown as WorkerLike);
    let store: Store | null = null;
    let left = false;
    const fail = (e: unknown) => { setError(e instanceof Error ? e.message : 'The stored data could not be opened.'); };
    openDatabase().then((db) => {
      if (left) { db.close(); return; }
      db.addEventListener('versionchange', () => { setError('BrowserGuard was updated. Reload this page.'); });
      store = new Store(db);
      setParts({ store, engine, adapter: createAdapter(api, __TARGET__) });
    }).catch(fail);
    return () => { left = true; engine.dispose(); store?.close(); };
  }, []);

  const reload = useCallback(async () => {
    if (!parts) return;
    const mine = ++turn.current;
    const next = await load(parts.store, parts.engine, latest.current);
    // A slower, older read must not replace a newer one.
    if (mine === turn.current) { latest.current = next; setData(next); }
  }, [parts]);

  useEffect(() => {
    if (!parts) return;
    const refresh = () => { reload().catch((e: unknown) => { if (!latest.current) setError(e instanceof Error ? e.message : 'The data could not be read.'); }); };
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

  // Asking less often than the browser's idle limit lets the old background context stop.
  const pending = data?.status.monitoring.pending === true;
  useEffect(() => {
    if (!pending) return;
    const timer = setInterval(() => { reload().catch(() => undefined); }, 40_000);
    return () => { clearInterval(timer); };
  }, [pending, reload]);

  useEffect(() => { if (data) document.documentElement.dataset.theme = data.status.prefs.theme; }, [data]);
  if (error) return failed(error);
  return parts && data ? <Context value={{ ...parts, data, send: sendRequest, reload, change, refresh }}>{children}</Context> : loading;
}
