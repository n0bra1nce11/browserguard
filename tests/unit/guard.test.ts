import 'fake-indexeddb/auto';
import { readFileSync } from 'node:fs';
import { IDBFactory } from 'fake-indexeddb';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import init from '#engine-wasm';
import { Guard } from '../../src/background/guard.ts';
import { callEngine } from '../../src/engine/wasm.ts';
import type { BrowserAdapter } from '../../src/platform/adapter.ts';
import type { ExtensionRecord, InventoryResult, PermissionState } from '../../src/shared/types.ts';
import { openDatabase, Store } from '../../src/store/store.ts';
import { extension } from './fixtures.ts';

beforeAll(async () => { await init({ module_or_path: readFileSync(new URL('../../dist/wasm/engine_bg.wasm', import.meta.url)) }); });

function area() {
  const data: Record<string, unknown> = {};
  return { data, get: async (k: string) => (k in data ? { [k]: structuredClone(data[k]) } : {}), set: async (v: Record<string, unknown>) => { Object.assign(data, structuredClone(v)); } };
}
let state: { list: ExtensionRecord[]; result: InventoryResult | null; permissions: PermissionState; now: number };
let local: ReturnType<typeof area>;
let session: ReturnType<typeof area>;
let store: Store;
const notify = vi.fn(async () => true);
const alarms: string[] = [];
const adapter = {
  family: 'chromium', describeBrowser: async () => ({ name: 'Chromium', version: '1' }), permissionState: async () => state.permissions, capabilities: async () => [], needsRestart: async () => false,
  readInventory: async () => state.result ?? { status: 'ok', extensions: structuredClone(state.list), limitations: [] }, normalize: (raw: unknown) => raw as ExtensionRecord,
  scheduleAlarm: async (n: string) => { alarms.push(n); return true; }, clearAlarm: async () => { alarms.length = 0; }, notify,
} as unknown as BrowserAdapter;
const make = () => new Guard({ adapter, store, local, session, engine: async (r) => callEngine(r), now: () => state.now, changed: () => undefined });

beforeEach(async () => {
  globalThis.indexedDB = new IDBFactory();
  store = new Store(await openDatabase());
  local = area(); session = area(); alarms.length = 0; notify.mockClear();
  state = { list: [extension('a')], result: null, permissions: { management: 'granted', notifications: 'granted', alarms: 'granted' }, now: 1000 };
});

describe('assessment', () => {
  it('treats the first list as a baseline, not as new installations', async () => {
    await make().refresh('manual');
    expect(await store.changes()).toEqual([]);
    expect((await make().status()).counts.extensions).toBe(1);
    state.list = [extension('a'), extension('self', { isSelf: true })];
    await make().refresh('manual');
    expect((await make().status()).counts.extensions).toBe(1);
  });
  it('records the time window of a change', async () => {
    const g = make();
    await g.refresh('manual');
    state.now = 5000;
    state.list = [extension('a', { version: '2' })];
    await g.refresh('manual');
    expect(await store.changes()).toMatchObject([{ kind: 'version_changed', at: 5000, notBefore: 1000 }]);
  });
  it('a failed read changes nothing and is reported', async () => {
    const g = make();
    await g.refresh('manual');
    state.result = { status: 'api_error', message: 'x' };
    expect(await g.refresh('manual')).toMatchObject({ status: 'api_error' });
    expect(await store.changes()).toEqual([]);
    expect((await g.status()).lastAttempt).toMatchObject({ status: 'api_error' });
  });
  it('runs overlapping refreshes one after another', async () => {
    const g = make();
    await g.refresh('manual');
    state.list = [extension('a'), extension('b')];
    await Promise.all([g.refresh('manual'), g.refresh('manual'), g.refresh('manual')]);
    expect(await store.changes()).toHaveLength(1);
  });
  it('starts from a new baseline after a restore', async () => {
    const g = make();
    await g.refresh('manual');
    await store.setMeta('baselineNext', true);
    state.list = [extension('z')];
    await g.refresh('manual');
    expect(await store.changes()).toEqual([]);
  });
});

describe('monitoring', () => {
  it('ignores events until monitoring is on', async () => {
    const g = make();
    await g.refresh('manual');
    state.list = [];
    await g.lifecycle('uninstalled', extension('a'));
    expect(await store.changes()).toEqual([]);
  });
  it('cannot start without extension access', async () => {
    state.permissions.management = 'not_granted';
    await expect(make().setMonitoring(true)).rejects.toMatchObject({ code: 'permission_missing' });
  });
  it('uses the event as the reason for a removal', async () => {
    const g = make();
    await g.setMonitoring(true);
    state.list = [];
    await g.lifecycle('uninstalled', extension('a'));
    expect(await store.changes()).toMatchObject([{ kind: 'removed', source: 'browser_event', confidence: 'high' }]);
  });
  it('finds missed changes after a restart and records the gap', async () => {
    await make().setMonitoring(true);
    session = area();
    state.now = 90_000;
    state.list = [extension('a'), extension('b')];
    await make().wake('startup');
    expect(await store.changes()).toMatchObject([{ kind: 'installed', extensionId: 'b', notBefore: 1000 }]);
    expect(await store.coverage()).toContainEqual(expect.objectContaining({ kind: 'gap', from: 1000, to: 90_000, reason: 'not_running' }));
  });
  it('a suspended background context is not a gap', async () => {
    await make().setMonitoring(true);
    state.now = 90_000;
    await make().wake('alarm');
    expect((await store.coverage()).filter((c) => c.kind === 'gap')).toEqual([]);
  });
  it('losing the permission opens a gap, and getting it back closes it', async () => {
    const g = make();
    await g.setMonitoring(true);
    state.permissions.management = 'not_granted';
    state.result = { status: 'permission_missing', message: '' };
    state.now = 2000;
    await g.permissionsChanged();
    expect((await g.status()).monitoring).toMatchObject({ enabled: true, effective: false, reason: 'permission_missing' });
    expect(await store.changes()).toEqual([]);
    state.permissions.management = 'granted';
    state.result = null;
    state.now = 3000;
    await g.permissionsChanged();
    expect(await store.coverage()).toContainEqual(expect.objectContaining({ kind: 'gap', from: 2000, to: 3000, reason: 'permission_missing' }));
  });
  it('stopping ends the monitoring period and the schedule', async () => {
    const g = make();
    await g.setMonitoring(true);
    expect(alarms).toHaveLength(1);
    state.now = 4000;
    await g.setMonitoring(false);
    expect(alarms).toHaveLength(0);
    expect(await store.coverage()).toContainEqual(expect.objectContaining({ kind: 'monitoring', from: 1000, to: 4000 }));
  });
  it('notifies without naming the extension, and only when turned on', async () => {
    const g = make();
    await g.setMonitoring(true);
    state.list = [extension('a'), extension('b', { name: 'SecretName', permissions: ['cookies'], hostPermissions: ['<all_urls>'] })];
    await g.lifecycle('installed', state.list[1]);
    expect(notify).not.toHaveBeenCalled();
    local.data.prefs = { ...(local.data.prefs as object), notify: true };
    state.list = [...state.list, extension('c', { name: 'SecretName', permissions: ['cookies'], hostPermissions: ['<all_urls>'] })];
    await g.lifecycle('installed', state.list[2]);
    expect(notify).toHaveBeenCalledOnce();
    expect(JSON.stringify(notify.mock.calls)).not.toContain('SecretName');
  });
});
it('falls back to defaults when stored preferences are damaged', async () => {
  local.data.prefs = { monitoring: 'yes', intervalMinutes: -5, theme: '<b>', extra: 1 };
  expect((await make().status()).prefs).toEqual({ monitoring: false, intervalMinutes: 60, notify: false, theme: 'system', retentionDays: 180, maxSnapshots: 100 });
});

describe('settings', () => {
  it('two changes at once do not undo each other', async () => {
    const g = make();
    await Promise.all([g.saveSettings({ theme: 'dark' }), g.saveSettings({ notify: true }), g.setMonitoring(true)]);
    expect(await g.prefs()).toMatchObject({ theme: 'dark', notify: true, monitoring: true });
  });
  it('holds the data lock while it writes', async () => {
    const held: string[] = [];
    const g = new Guard({ adapter, store, local, session, engine: async (r) => callEngine(r), now: () => state.now, changed: () => undefined, lock: async (work) => { held.push('in'); const v = await work(); held.push('out'); return v; } });
    await g.refresh('manual');
    expect(held).toEqual(['in', 'out']);
  });
  it('starting again after a stop of the context records the gap once', async () => {
    const g = make();
    await g.setMonitoring(true);
    delete session.data.alive; state.now = 9000;
    await make().boot(); await make().boot();
    expect((await store.coverage()).filter((c) => c.kind === 'gap')).toHaveLength(1);
  });
});

describe('a background context that started before access was granted', () => {
  const deps = { adapter, engine: async (r: object) => callEngine(r), now: () => state.now, changed: () => undefined };
  it('says that events are pending when it cannot read the list yet, and records no failure', async () => {
    const g = new Guard({ ...deps, store, local, session, listening: false, adapter: { ...adapter, needsRestart: async () => true, readInventory: async () => ({ status: 'api_unavailable', message: 'x' }) } });
    await g.setMonitoring(true);
    const s = await g.status();
    expect(s.monitoring).toMatchObject({ enabled: true, effective: true, pending: true });
    expect(s.lastAttempt).toBeNull();
  });
  it('also says so when the list is readable but events would be lost after a suspension', async () => {
    const g = new Guard({ ...deps, store, local, session, listening: false });
    await g.setMonitoring(true);
    expect((await g.status()).monitoring.pending).toBe(true);
    expect((await make().status()).monitoring.pending).toBe(false);
  });
});

describe('every start of the background context', () => {
  it('compares the list while monitoring is on, after the browser has settled', async () => {
    await make().setMonitoring(true);
    const waits: number[] = [];
    const g = new Guard({ adapter, store, local, session, engine: async (r) => callEngine(r), now: () => state.now, changed: () => undefined, wait: async (ms) => { waits.push(ms); state.list = [extension('a'), extension('b')]; } });
    await g.boot();
    expect(waits).toHaveLength(1);
    expect(await store.changes()).toMatchObject([{ kind: 'installed', extensionId: 'b' }]);
    expect((await store.coverage()).filter((c) => c.kind === 'gap')).toEqual([]);
  });
  it('reads nothing while monitoring is off', async () => {
    await make().boot();
    expect(await store.latestSnapshot()).toBeNull();
  });
});

describe('removal events', () => {
  it('accepts the bare identifier that Chromium sends', async () => {
    const g = new Guard({ adapter: { ...adapter, normalize: () => null }, store, local, session, engine: async (r) => callEngine(r), now: () => state.now, changed: () => undefined });
    await g.setMonitoring(true);
    state.list = [];
    await g.lifecycle('uninstalled', 'a');
    expect(await store.changes()).toMatchObject([{ kind: 'removed', source: 'browser_event' }]);
  });
  it('remembers an event that arrives before the list changes', async () => {
    const g = make();
    await g.setMonitoring(true);
    await g.lifecycle('uninstalled', extension('a'));
    state.now += 2000; state.list = [];
    await g.refresh('manual');
    expect(await store.changes()).toMatchObject([{ kind: 'removed' }]);
  });
});

describe('consent at the moment of collection', () => {
  it('a waiting automatic check does nothing after monitoring was stopped', async () => {
    let open: () => void = () => undefined;
    const gate = new Promise<void>((r) => { open = r; });
    const g = new Guard({ adapter, store, local, session, engine: async (r) => callEngine(r), now: () => state.now, changed: () => undefined, wait: () => gate });
    await make().setMonitoring(true);
    const pending = [g.boot(), g.wake('alarm'), g.lifecycle('installed', extension('b')), g.permissionsChanged()];
    await make().setMonitoring(false); await store.clearAll();
    state.list = [extension('a'), extension('b')];
    open(); await Promise.all(pending);
    expect(await store.latestSnapshot()).toBeNull();
    expect(await store.coverage()).toEqual([]);
  });
  it('every automatic check waits until the browser has settled', async () => {
    await make().setMonitoring(true);
    let ready = false; const seen: boolean[] = [];
    const g = new Guard({ adapter: { ...adapter, readInventory: async () => { seen.push(ready); return adapter.readInventory(); } }, store, local, session, engine: async (r) => callEngine(r), now: () => state.now, changed: () => undefined, wait: async () => { await Promise.resolve(); ready = true; } });
    await g.lifecycle('enabled', extension('a'));
    expect(seen).toEqual([true]);
  });
});

describe('failures', () => {
  const failing = (op: string) => new Guard({ adapter, store, local, session, engine: async (r) => { if ((r as { op: string }).op === op) throw new Error('stopped'); return callEngine(r); }, now: () => state.now, changed: () => undefined });
  it('a list without an assessment is not called a success', async () => {
    expect(await failing('assess').refresh('manual')).toMatchObject({ status: 'assessment_failed' });
    const s = await make().status();
    expect(s.lastAttempt).toMatchObject({ status: 'assessment_failed' });
    expect(s).toMatchObject({ lastList: 1000, lastAssessment: null });
    state.now = 2000; await make().refresh('manual');
    expect(await make().status()).toMatchObject({ lastAttempt: { status: 'ok' }, lastAssessment: 2000 });
  });
  it('a comparison that fails is recorded and keeps the old list', async () => {
    await make().refresh('manual'); state.now = 2000; state.list = [];
    expect(await failing('diff_inventories').refresh('manual')).toMatchObject({ status: 'assessment_failed' });
    expect((await store.latestSnapshot())?.extensions).toHaveLength(1);
  });
  it('a notification that fails does not fail the check', async () => {
    const changed = vi.fn();
    const g = new Guard({ adapter: { ...adapter, notify: async () => { throw new Error('no'); } }, store, local, session, engine: async (r) => callEngine(r), now: () => state.now, changed });
    await g.setMonitoring(true); await g.saveSettings({ notify: true }); changed.mockClear();
    state.list = [extension('a'), extension('b', { permissions: ['cookies'], hostPermissions: ['<all_urls>'] })];
    await g.lifecycle('installed', state.list[1]);
    expect(changed).toHaveBeenCalled();
    expect((await g.status()).lastAttempt).toMatchObject({ status: 'ok' });
  });
});

describe('reviews', () => {
  const risky = (over = {}) => extension('b', { permissions: ['cookies'], hostPermissions: ['<all_urls>'], ...over });
  it('settle a finding only for the evidence that was seen', async () => {
    const g = make(); state.list = [risky()]; await g.refresh('manual');
    const count = async () => (await g.status()).counts.review;
    expect(await count()).toBeGreaterThan(0);
    for (const f of await store.findings()) await store.saveReview({ findingId: f.id, status: 'done', note: '', reason: '', acceptedUntil: null, fingerprint: f.finding.fingerprint }, state.now);
    expect(await count()).toBe(0);
    state.now = 5000; state.list = [risky({ permissions: ['cookies', 'history', 'debugger'] })]; await g.refresh('manual');
    expect(await count()).toBeGreaterThan(0);
  });
});

describe('access that was not reported for a while', () => {
  it('a change in it is dated from the last time it was known', async () => {
    const g = make(); state.list = [extension('a', { permissions: ['tabs'] })]; await g.refresh('manual');
    state.now = 2000; state.list = [extension('a', { permissions: null, hostPermissions: null, enabled: false })]; await g.refresh('manual');
    state.now = 3000; state.list = [extension('a', { permissions: ['tabs', 'cookies'] })]; await g.refresh('manual');
    expect((await store.changes()).find((c) => c.kind === 'permissions_expanded')).toMatchObject({ at: 3000, notBefore: 1000 });
  });
  it('is remembered across a new starting point', async () => {
    const g = make(); state.list = [extension('a', { permissions: ['tabs'] })]; await g.refresh('manual');
    await store.setMeta('baselineNext', true); state.now = 2000;
    state.list = [extension('a', { permissions: null, hostPermissions: null })]; await g.refresh('manual');
    expect((await store.latestSnapshot())?.extensions[0]?.lastKnown).toMatchObject({ permissions: ['tabs'] });
    expect(await store.changes()).toEqual([]);
  });
});
