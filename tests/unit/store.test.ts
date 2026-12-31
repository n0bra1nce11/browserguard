import 'fake-indexeddb/auto';
import { IDBFactory } from 'fake-indexeddb';
import { beforeEach, describe, expect, it } from 'vitest';
import { createBackup, parseBackup } from '../../src/store/backup.ts';
import { MIGRATIONS, openDatabase, Store } from '../../src/store/store.ts';
import { change, extension, snapshot } from './fixtures.ts';

beforeEach(() => { globalThis.indexedDB = new IDBFactory(); });
const fresh = async () => new Store(await openDatabase());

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
  const finding = (id: string) => ({ id, ruleId: 'R', rulesetVersion: '1', title: 't', severity: 'high' as const, nature: 'context_review' as const, subject: { kind: 'extension' as const, id: 'a', name: 'a' }, evidence: [{ kind: 'observed' as const, source: 'browser_api' as const, statement: 's' }], confidence: 'high' as const, limitations: [], explanation: 'e', recommendation: 'r' });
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
    await s.saveReview({ findingId: '1', status: 'accepted_risk', note: 'n', reason: 'known', acceptedUntil: 99 }, 11);
    await s.saveReview({ findingId: '1', status: 'open', note: '', reason: '', acceptedUntil: null }, 12);
    expect((await s.findings())[0]?.finding.evidence).toHaveLength(1);
    expect((await s.reviews())[0]).toMatchObject({ status: 'open', history: [{ at: 11, status: 'accepted_risk' }, { at: 12, status: 'open' }] });
  });
  it('requires a reason to accept a risk', async () => {
    const s = await fresh();
    await expect(s.saveReview({ findingId: '1', status: 'accepted_risk', note: '', reason: ' ', acceptedUntil: null }, 1)).rejects.toThrow(/reason/);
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
    await s.restore(parseBackup(text).data);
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
  it('rejects an oversized file before parsing it', () => { expect(() => parseBackup('x'.repeat(50 * 1024 * 1024 + 1))).toThrow(/large/); });
});
it('deletes everything on request', async () => {
  const s = await fresh();
  await s.commitRefresh({ snapshot: snapshot(1, [extension('a')]), changes: [change('installed', 'a')], notBefore: 0 });
  await s.clearAll();
  expect(await s.latestSnapshot()).toBeNull();
  expect(await s.changes()).toEqual([]);
});
