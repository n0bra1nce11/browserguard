import type { ChangeRecord, CoverageReason, CoverageRecord, Finding, FindingRecord, FoundChange, Policy, Review, ReviewInput, SavedPackage, Snapshot, SnapshotInput } from '../shared/types.ts';

const NAME = 'browserguard';
export type Migration = (db: IDBDatabase, transaction: IDBTransaction) => void;
/** One entry per schema version. Released entries are never edited, only added to. */
export const MIGRATIONS: readonly Migration[] = [
  (db) => {
    for (const name of ['snapshots', 'changes', 'coverage']) db.createObjectStore(name, { keyPath: 'id', autoIncrement: true });
    for (const [name, key] of [['findings', 'id'], ['reviews', 'findingId'], ['policies', 'id'], ['packages', 'sha256']] as const) db.createObjectStore(name, { keyPath: key });
    db.createObjectStore('meta');
  },
];
export const STORES = ['snapshots', 'changes', 'coverage', 'findings', 'reviews', 'policies', 'packages'] as const;
type StoreName = (typeof STORES)[number];
export interface Dump { snapshots: Snapshot[]; changes: ChangeRecord[]; coverage: CoverageRecord[]; findings: FindingRecord[]; reviews: Review[]; policies: Policy[]; packages: SavedPackage[] }
export interface Retention { now: number; days: number; maxSnapshots: number; maxChanges: number; maxPackages: number }
export const MAX_TEXT = 4000;

export function openDatabase(migrations: readonly Migration[] = MIGRATIONS): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(NAME, migrations.length);
    request.onupgradeneeded = (event) => {
      const transaction = request.transaction;
      if (!transaction) return;
      try {
        for (const migrate of migrations.slice(event.oldVersion)) migrate(request.result, transaction);
      } catch {
        // The browser then restores the previous version as it was.
        transaction.abort();
      }
    };
    request.onsuccess = () => {
      const db = request.result;
      // Lets a newer BrowserGuard page upgrade the database.
      db.onversionchange = () => { db.close(); };
      resolve(db);
    };
    request.onerror = () => { reject(request.error?.name === 'VersionError' ? new Error('The stored data comes from a newer BrowserGuard version.') : new Error('The local database could not be opened.')); };
    request.onblocked = () => { reject(new Error('Close other BrowserGuard tabs and try again.')); };
  });
}

const done = <T>(request: IDBRequest<T>): Promise<T> => new Promise((resolve, reject) => { request.onsuccess = () => { resolve(request.result); }; request.onerror = () => { reject(request.error ?? new Error('storage')); }; });

/** What makes two lists different. The time of last known access does not count. */
const contentOf = (s: SnapshotInput) => stable([s.extensions.map((e) => ({ ...e, lastKnown: e.lastKnown && { ...e.lastKnown, at: 0 } })), s.limitations, s.permissions, s.browser]);
/** Text that does not depend on the order of fields, which differs in restored data. */
function stable(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) => (typeof v === 'object' && v !== null && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) : v));
}

export class Store {
  constructor(private readonly db: IDBDatabase) {}
  close(): void { this.db.close(); }

  /** Runs `work` in one transaction. Either all of its writes are stored or none. */
  private async write<T>(names: readonly string[], work: (get: (name: string) => IDBObjectStore) => Promise<T>): Promise<T> {
    const transaction = this.db.transaction([...names], 'readwrite');
    const finished = new Promise<void>((resolve, reject) => {
      transaction.oncomplete = () => { resolve(); };
      transaction.onabort = () => { reject(new Error('The data could not be saved. Nothing was changed.')); };
    });
    finished.catch(() => undefined);
    try {
      const value = await work((name) => transaction.objectStore(name));
      await finished;
      return value;
    } catch (error) {
      try { transaction.abort(); } catch { /* already finished */ }
      throw error;
    }
  }
  private all<T>(name: StoreName): Promise<T[]> { return done(this.db.transaction(name).objectStore(name).getAll() as IDBRequest<T[]>); }

  async latestSnapshot(): Promise<Snapshot | null> {
    const cursor = await done(this.db.transaction('snapshots').objectStore('snapshots').openCursor(null, 'prev'));
    return (cursor?.value as Snapshot | undefined) ?? null;
  }
  async snapshots(): Promise<Snapshot[]> { return (await this.all<Snapshot>('snapshots')).sort((a, b) => b.id - a.id); }
  async changes(): Promise<ChangeRecord[]> { return (await this.all<ChangeRecord>('changes')).sort((a, b) => b.at - a.at || b.id - a.id); }
  async coverage(): Promise<CoverageRecord[]> { return (await this.all<CoverageRecord>('coverage')).sort((a, b) => b.from - a.from || b.id - a.id); }
  async findings(): Promise<FindingRecord[]> { return this.all('findings'); }
  async reviews(): Promise<Review[]> { return this.all('reviews'); }
  async policies(): Promise<Policy[]> { return (await this.all<Policy>('policies')).sort((a, b) => a.name.localeCompare(b.name)); }
  async packages(): Promise<SavedPackage[]> { return (await this.all<SavedPackage>('packages')).sort((a, b) => b.savedAt - a.savedAt); }

  async commitRefresh(input: { snapshot: SnapshotInput; changes: FoundChange[]; notBefore: number | null }): Promise<void> {
    const { snapshot, changes, notBefore } = input;
    await this.write(['snapshots', 'changes', 'meta'], async (get) => {
      const latest = (await done(get('snapshots').openCursor(null, 'prev')))?.value as Snapshot | undefined;
      if (latest && contentOf(latest) === contentOf(snapshot)) get('snapshots').put({ ...latest, confirmedAt: snapshot.at });
      else get('snapshots').add({ ...snapshot, confirmedAt: snapshot.at });
      for (const c of changes) {
        get('changes').add({ ...c, at: snapshot.at, notBefore: c.notBefore ?? notBefore, browser: snapshot.browser.family, permission: snapshot.permissions.management, limitations: snapshot.limitations.map((l) => l.code) });
      }
      get('meta').put(false, 'baselineNext');
    });
  }

  /** Stores the current findings and returns those that are new or have new evidence. */
  async syncFindings(current: Finding[], at: number): Promise<string[]> {
    return this.write(['findings'], async (get) => {
      const store = get('findings');
      const old = new Map((await done(store.getAll() as IDBRequest<FindingRecord[]>)).map((f) => [f.id, f]));
      const fresh: string[] = [];
      for (const finding of current) {
        const known = old.get(finding.id);
        if (!known?.active || known.finding.fingerprint !== finding.fingerprint) fresh.push(finding.id);
        store.put({ id: finding.id, finding, firstSeen: known?.firstSeen ?? at, lastSeen: at, activeSince: known?.active ? known.activeSince : at, active: true } satisfies FindingRecord);
        old.delete(finding.id);
      }
      for (const gone of old.values()) if (gone.active) store.put({ ...gone, active: false });
      return fresh;
    });
  }

  async saveReview(input: ReviewInput, at: number): Promise<void> {
    if (input.status === 'accepted_risk' && input.reason.trim() === '') throw new Error('Give a reason before you accept a risk.');
    if (input.acceptedUntil !== null && input.acceptedUntil <= at) throw new Error('Choose a day that is not over yet.');
    if (input.note.length > MAX_TEXT || input.reason.length > MAX_TEXT) throw new Error('The text is too long.');
    await this.write(['reviews'], async (get) => {
      const known = (await done(get('reviews').get(input.findingId) as IDBRequest<Review | undefined>));
      const history = known?.history ?? [];
      const next = known?.status === input.status ? history : [...history, { at, status: input.status }].slice(-50);
      get('reviews').put({ ...input, updatedAt: at, history: next } satisfies Review);
    });
  }
  async savePolicy(policy: Policy): Promise<void> { await this.write(['policies'], async (get) => { get('policies').put(policy); }); }
  async deletePolicy(id: string): Promise<void> { await this.write(['policies'], async (get) => { get('policies').delete(id); }); }
  async savePackage(p: SavedPackage): Promise<void> { await this.write(['packages'], async (get) => { get('packages').put(p); }); }
  async deletePackage(sha256: string): Promise<void> { await this.write(['packages'], async (get) => { get('packages').delete(sha256); }); }

  async meta<T>(key: string): Promise<T | undefined> { return done(this.db.transaction('meta').objectStore('meta').get(key) as IDBRequest<T | undefined>); }
  async setMeta(key: string, value: unknown): Promise<void> { await this.write(['meta'], async (get) => { get('meta').put(value, key); }); }

  async addCoverage(record: Omit<CoverageRecord, 'id'>): Promise<void> { await this.write(['coverage'], async (get) => { get('coverage').add(record); }); }
  /** Opens a period unless the same one is already open. */
  async openCoverage(kind: CoverageRecord['kind'], reason: CoverageReason, from: number): Promise<void> {
    if ((await this.coverage()).some((c) => c.kind === kind && c.to === null && c.reason === reason)) return;
    await this.addCoverage({ kind, reason, from, to: null });
  }
  async closeCoverage(kind: CoverageRecord['kind'], to: number): Promise<void> {
    await this.write(['coverage'], async (get) => {
      for (const c of await done(get('coverage').getAll() as IDBRequest<CoverageRecord[]>)) if (c.kind === kind && c.to === null) get('coverage').put({ ...c, to: Math.max(c.from, to) });
    });
  }

  async prune({ now, days, maxSnapshots, maxChanges, maxPackages }: Retention): Promise<void> {
    const oldest = now - days * 86_400_000;
    await this.write(STORES, async (get) => {
      const drop = async <T>(name: StoreName, order: (a: T, b: T) => number, expired: (item: T, rank: number) => boolean, key: (item: T) => IDBValidKey) => {
        const items = (await done(get(name).getAll() as IDBRequest<T[]>)).sort(order);
        items.forEach((item, rank) => { if (expired(item, rank)) get(name).delete(key(item)); });
      };
      await drop<Snapshot>('snapshots', (a, b) => b.id - a.id, (s, rank) => rank > 0 && (rank >= maxSnapshots || s.confirmedAt < oldest), (s) => s.id);
      await drop<ChangeRecord>('changes', (a, b) => b.id - a.id, (c, rank) => rank >= maxChanges || c.at < oldest, (c) => c.id);
      await drop<CoverageRecord>('coverage', (a, b) => b.id - a.id, (c, rank) => c.to !== null && (rank >= 1000 || c.to < oldest), (c) => c.id);
      await drop<SavedPackage>('packages', (a, b) => b.savedAt - a.savedAt, (_p, rank) => rank >= maxPackages, (p) => p.sha256);
      // Findings that a person has reviewed stay until the person deletes the data.
      const reviewed = new Set((await done(get('reviews').getAllKeys())) as string[]);
      await drop<FindingRecord>('findings', (a, b) => b.lastSeen - a.lastSeen, (f) => !f.active && f.lastSeen < oldest && !reviewed.has(f.id), (f) => f.id);
    });
  }

  /** Reads everything at one moment. */
  async dump(): Promise<Dump> {
    const transaction = this.db.transaction([...STORES]);
    const [snapshots, changes, coverage, findings, reviews, policies, packages] = await Promise.all(STORES.map((name) => done(transaction.objectStore(name).getAll() as IDBRequest<unknown[]>)));
    return { snapshots, changes, coverage, findings, reviews, policies, packages } as Dump;
  }
  /** Replaces everything in one transaction. The next refresh starts from a new baseline. */
  async restore(backup: { createdAt: number; data: Dump }, { now, monitoring }: { now: number; monitoring: boolean }): Promise<void> {
    const { data, createdAt } = backup;
    // Nothing is known about the time after the backup, so its open periods end there.
    const coverage = data.coverage.map((c) => (c.to === null ? { ...c, to: Math.max(c.from, createdAt) } : c));
    await this.write([...STORES, 'meta'], async (get) => {
      await this.empty(get);
      for (const name of ['findings', 'reviews', 'policies', 'packages'] as const) for (const item of data[name]) get(name).put(item);
      // These get new numbers in the same order. A number from a file could block later ones.
      for (const [name, items] of [['snapshots', data.snapshots], ['changes', data.changes], ['coverage', coverage]] as const) {
        for (const entry of [...items].sort((a, b) => a.id - b.id)) { const item: Partial<typeof entry> = { ...entry }; delete item.id; get(name).add(item); }
      }
      if (monitoring) get('coverage').add({ kind: 'monitoring', reason: 'user', from: now, to: null } satisfies Omit<CoverageRecord, 'id'>);
      get('meta').put(true, 'baselineNext');
    });
  }
  /** Removes all data. The mark that tells this database apart from others stays. */
  private async empty(get: (name: string) => IDBObjectStore): Promise<void> {
    const mark: unknown = await done(get('meta').get('storeMark'));
    for (const name of [...STORES, 'meta']) get(name).clear();
    if (mark !== undefined) get('meta').put(mark, 'storeMark');
  }
  async clearAll(): Promise<void> { await this.write([...STORES, 'meta'], (get) => this.empty(get)); }
}
