import 'fake-indexeddb/auto';
import { IDBFactory } from 'fake-indexeddb';
import { beforeEach, describe, expect, it } from 'vitest';
import { createAdapter } from '../../src/platform/adapter.ts';
import { createBackup, MAX_BACKUP_BYTES, parseBackup, writeBackup } from '../../src/store/backup.ts';
import { claimStore, isMainStore } from '../../src/store/identity.ts';
import { MIGRATIONS, openDatabase, Store } from '../../src/store/store.ts';
import { change, extension, snapshot } from './fixtures.ts';

beforeEach(() => { globalThis.indexedDB = new IDBFactory(); });
const fresh = async () => new Store(await openDatabase());

const finding = (id: string, fingerprint = 'f1') => ({ id, fingerprint, ruleId: 'R', rulesetVersion: '1', title: 't', severity: 'high' as const, nature: 'context_review' as const, subject: { kind: 'extension' as const, id: 'a', name: 'a' }, evidence: [{ kind: 'observed' as const, source: 'browser_api' as const, statement: 's' }], confidence: 'high' as const, limitations: [], explanation: 'e', recommendation: 'r' });

describe('collection', () => {
  it('stores a snapshot and its changes together', async () => {
    const s = await fresh();
    await s.commitRefresh({ snapshot: snapshot(1, [extension('a')]), changes: [change('installed', 'a')], notBefore: 0 });
    expect((await s.latestSnapshot())?.extensions[0]?.id).toBe('a');
    expect(await s.changes()).toMatchObject([{ kind: 'installed', at: 1, notBefore: 0 }]);
  });
  it('confirms an unchanged snapshot instead of storing it again', async () => {
    const s = await fresh();
    await s.commitRefresh({ snapshot: snapshot(1, [extension('a')]), changes: [], notBefore: null });
    await s.commitRefresh({ snapshot: snapshot(9, [extension('a')]), changes: [], notBefore: 1 });
    expect(await s.snapshots()).toHaveLength(1);
    expect((await s.latestSnapshot())?.confirmedAt).toBe(9);
  });
  it('applies retention without removing the newest snapshot', async () => {
    const s = await fresh();
    for (let i = 1; i <= 5; i++) await s.commitRefresh({ snapshot: snapshot(i, [extension('a', { version: String(i) })]), changes: [change('version_changed', 'a')], notBefore: i - 1 });
    await s.prune({ now: 5, days: 1, maxSnapshots: 2, maxChanges: 3, maxPackages: 1 });
    expect((await s.snapshots()).map((x) => x.at)).toEqual([5, 4]);
    expect(await s.changes()).toHaveLength(3);
    await s.prune({ now: 5 + 10 * 86_400_000, days: 1, maxSnapshots: 2, maxChanges: 3, maxPackages: 1 });
    expect((await s.snapshots()).map((x) => x.at)).toEqual([5]);
  });
});

describe('findings and reviews', () => {
  it('keeps first-seen dates and marks missing findings as no longer present', async () => {
    const s = await fresh();
    expect(await s.syncFindings([finding('1'), finding('2')], 10)).toEqual(['1', '2']);
    expect(await s.syncFindings([finding('1')], 20)).toEqual([]);
    const all = Object.fromEntries((await s.findings()).map((f) => [f.id, f]));
    expect(all['1']).toMatchObject({ firstSeen: 10, lastSeen: 20, active: true });
    expect(all['2']).toMatchObject({ firstSeen: 10, lastSeen: 10, active: false });
  });
  it('accepting a risk keeps the finding and its evidence, and records history', async () => {
    const s = await fresh();
    await s.syncFindings([finding('1')], 10);
    await s.saveReview({ findingId: '1', status: 'accepted_risk', note: 'n', reason: 'known', acceptedUntil: 99, fingerprint: 'f1' }, 11);
    await s.saveReview({ findingId: '1', status: 'open', note: '', reason: '', acceptedUntil: null, fingerprint: 'f1' }, 12);
    expect((await s.findings())[0]?.finding.evidence).toHaveLength(1);
    expect((await s.reviews())[0]).toMatchObject({ status: 'open', history: [{ at: 11, status: 'accepted_risk' }, { at: 12, status: 'open' }] });
  });
  it('requires a reason to accept a risk', async () => {
    const s = await fresh();
    await expect(s.saveReview({ findingId: '1', status: 'accepted_risk', note: '', reason: ' ', acceptedUntil: null, fingerprint: null }, 1)).rejects.toThrow(/reason/);
  });
});

describe('evidence that changes', () => {
  it('counts as new, and a finding that returns has a new start', async () => {
    const s = await fresh();
    await s.syncFindings([finding('1')], 10);
    expect(await s.syncFindings([finding('1', 'f2')], 20)).toEqual(['1']);
    expect((await s.findings())[0]).toMatchObject({ firstSeen: 10, activeSince: 10 });
    await s.syncFindings([], 30); await s.syncFindings([finding('1', 'f2')], 40);
    expect((await s.findings())[0]).toMatchObject({ firstSeen: 10, activeSince: 40 });
  });
  it('a risk cannot be accepted until a day that is over', async () => {
    const s = await fresh();
    await expect(s.saveReview({ findingId: '1', status: 'accepted_risk', note: '', reason: 'r', acceptedUntil: 5, fingerprint: null }, 6)).rejects.toThrow(/day/);
  });
});

describe('separate storage of container tabs', () => {
  const area = () => { const data: Record<string, unknown> = {}; return { data, get: async (k: string) => (k in data ? { [k]: data[k] } : {}), set: async (v: Record<string, unknown>) => { Object.assign(data, v); } }; };
  it('a page sees that its database is not the one of the background service', async () => {
    const local = area(); const main = await fresh();
    await claimStore(main, local);
    expect(await isMainStore(main, local)).toBe(true);
    globalThis.indexedDB = new IDBFactory();
    expect(await isMainStore(await fresh(), local)).toBe(false);
  });
  it('is still recognized after data was deleted or restored', async () => {
    const local = area(); const s = await fresh();
    await claimStore(s, local);
    const b = createBackup(await s.dump(), 5);
    await s.clearAll(); expect(await isMainStore(s, local)).toBe(true);
    await s.restore(b, { now: 9, monitoring: false }); expect(await isMainStore(s, local)).toBe(true);
    await claimStore(s, local); expect(await isMainStore(s, local)).toBe(true);
  });
  it('the background service claims a database that was replaced', async () => {
    const local = area(); await claimStore(await fresh(), local);
    globalThis.indexedDB = new IDBFactory(); const s = await fresh();
    await claimStore(s, local); expect(await isMainStore(s, local)).toBe(true);
  });
});

describe('migration', () => {
  it('upgrades and keeps data', async () => {
    const s = await fresh();
    await s.commitRefresh({ snapshot: snapshot(1, [extension('a')]), changes: [], notBefore: null });
    s.close();
    const next = new Store(await openDatabase([...MIGRATIONS, (db) => { db.createObjectStore('extra'); }]));
    expect((await next.latestSnapshot())?.at).toBe(1);
  });
  it('a failed upgrade leaves the old data intact', async () => {
    const s = await fresh();
    await s.commitRefresh({ snapshot: snapshot(1, [extension('a')]), changes: [], notBefore: null });
    s.close();
    await expect(openDatabase([...MIGRATIONS, (db) => { db.deleteObjectStore('snapshots'); throw new Error('stop'); }])).rejects.toBeTruthy();
    expect((await (await fresh()).latestSnapshot())?.at).toBe(1);
  });
  it('refuses data from a newer version', async () => {
    (await openDatabase([...MIGRATIONS, () => undefined])).close();
    await expect(openDatabase()).rejects.toThrow(/newer/);
  });
});

describe('backup', () => {
  const filled = async () => { const s = await fresh(); await s.commitRefresh({ snapshot: snapshot(1, [extension('a')]), changes: [change('installed', 'a')], notBefore: 0 }); return s; };
  it('round-trips', async () => {
    const text = JSON.stringify(createBackup(await (await filled()).dump(), 5));
    globalThis.indexedDB = new IDBFactory();
    const s = await fresh();
    await s.restore(parseBackup(text), { now: 9, monitoring: false });
    expect((await s.latestSnapshot())?.extensions[0]?.id).toBe('a');
    expect(await s.meta('baselineNext')).toBe(true);
  });
  it.each([
    ['text', 'not json'], ['other format', '{"format":"x"}'],
    ['unknown field', (b: Record<string, unknown>) => { b.extra = 1; }],
    ['wrong type', (b: { data: { snapshots: { at: unknown }[] } }) => { const x = b.data.snapshots[0]; if (x) x.at = 'soon'; }],
    ['prototype key', (b: { data: { snapshots: { extensions: unknown[] }[] } }) => { b.data.snapshots[0]?.extensions.push(JSON.parse('{"__proto__":{"admin":true}}')); }],
    ['unknown store', (b: { data: Record<string, unknown> }) => { b.data.other = []; }],
  ])('rejects %s and changes nothing', async (_n, change_) => {
    const s = await filled();
    const backup = createBackup(await s.dump(), 5);
    let text = change_ as string;
    if (typeof change_ === 'function') { const copy = JSON.parse(JSON.stringify(backup)); (change_ as (b: unknown) => void)(copy); text = JSON.stringify(copy); }
    expect(() => parseBackup(text)).toThrow();
    expect(({} as { admin?: boolean }).admin).toBeUndefined();
    expect((await s.latestSnapshot())?.at).toBe(1);
  });
  it('rejects an oversized file before parsing it', () => { expect(() => parseBackup({ length: MAX_BACKUP_BYTES + 1 } as string)).toThrow(/large/); });
  it.each([-1, 8.64e15 + 1, 1.5e300])('rejects the impossible time %d', async (at) => {
    const b = JSON.parse(JSON.stringify(createBackup(await (await filled()).dump(), 5))); b.data.snapshots[0].confirmedAt = at;
    expect(() => parseBackup(JSON.stringify(b))).toThrow(/time/);
  });
  it('never hands out a backup that it could not read again', async () => {
    const s = await filled();
    expect(parseBackup(writeBackup(await s.dump(), 5)).data.snapshots).toHaveLength(1);
    await s.savePolicy({ schema: 'browserguard.policy/1', id: 'x'.repeat(500), name: 'n', description: '', enabled: true, rules: [], exceptions: [] });
    const dump = await s.dump();
    expect(() => writeBackup(dump, 5)).toThrow(/backup/);
  });
  it('long texts from another extension never prevent a backup', async () => {
    const adapter = createAdapter({ runtime: { id: 'self' } } as never, 'chromium');
    for (const over of [{ description: '\u{1f389}'.repeat(400) }, { name: '\u{1f389}'.repeat(200) }, { name: `a${'\u{1f389}'.repeat(200)}` }, { homepageUrl: `https://${'a'.repeat(600)}.example/` }, { hostPermissions: [`https://${'\u{1f600}'.repeat(1100)}/*`] }]) {
      const e = adapter.normalize({ id: 'a', name: 'n', version: '1', enabled: true, type: 'extension', permissions: [], hostPermissions: [], description: '', ...over } as never);
      if (!e) throw new Error('expected an extension');
      expect(JSON.stringify(e)).not.toMatch(/\\ud[89ab]/i);
      const s = await fresh();
      await s.commitRefresh({ snapshot: snapshot(1, [e]), changes: [], notBefore: null });
      const dump = await s.dump();
      expect(() => writeBackup(dump, 5)).not.toThrow();
      await s.clearAll();
    }
  });
  it('huge identifiers in a backup do not stop later writes', async () => {
    const b = createBackup(await (await filled()).dump(), 5);
    for (const x of [...b.data.snapshots, ...b.data.changes]) x.id = Number.MAX_SAFE_INTEGER;
    const s = await fresh();
    await s.restore(parseBackup(JSON.stringify(b)), { now: 9, monitoring: false });
    await s.commitRefresh({ snapshot: snapshot(10, [extension('b')]), changes: [change('installed', 'b')], notBefore: 1 });
    expect((await s.latestSnapshot())?.extensions[0]?.id).toBe('b');
    expect(await s.changes()).toHaveLength(2);
  });
  it('ends open periods at the time of the backup and starts a new one while monitoring', async () => {
    const s = await filled();
    await s.openCoverage('monitoring', 'user', 2); await s.openCoverage('gap', 'permission_missing', 3);
    const b = parseBackup(writeBackup(await s.dump(), 5));
    await s.restore(b, { now: 9, monitoring: true });
    expect((await s.coverage()).map(({ kind, from, to }) => [kind, from, to])).toEqual([['monitoring', 9, null], ['gap', 3, 5], ['monitoring', 2, 5]]);
  });
  it('an unchanged list after a restore is not stored twice', async () => {
    const s = await filled();
    await s.restore(parseBackup(writeBackup(await s.dump(), 5)), { now: 9, monitoring: false });
    await s.commitRefresh({ snapshot: snapshot(10, [extension('a')]), changes: [], notBefore: null });
    expect(await s.snapshots()).toHaveLength(1);
  });
});
it('deletes everything on request', async () => {
  const s = await fresh();
  await s.commitRefresh({ snapshot: snapshot(1, [extension('a')]), changes: [change('installed', 'a')], notBefore: 0 });
  await s.clearAll();
  expect(await s.latestSnapshot()).toBeNull();
  expect(await s.changes()).toEqual([]);
});
