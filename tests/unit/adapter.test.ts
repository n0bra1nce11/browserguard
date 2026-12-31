import { describe, expect, it, vi } from 'vitest';
import { createAdapter } from '../../src/platform/adapter.ts';
import type { WebExt } from '../../src/platform/webext.ts';

const event = () => ({ addListener: vi.fn(), removeListener: vi.fn(), hasListener: vi.fn() });
function api(granted: string[], management?: Record<string, unknown>): WebExt {
  return {
    runtime: { id: 'self', getManifest: () => ({ version: '1.0.0', permissions: ['storage'], optional_permissions: ['management', 'notifications', 'alarms'] }) },
    permissions: { getAll: async () => ({ permissions: ['storage', ...granted], origins: [] }), request: vi.fn(async () => true), remove: vi.fn(async () => true), onAdded: event(), onRemoved: event() },
    management,
  } as unknown as WebExt;
}
const item = { id: 'a', name: 'A', version: '1', enabled: true, type: 'extension', installType: 'normal', permissions: ['tabs'], hostPermissions: ['https://a.com/*'], mayDisable: true };

describe('inventory', () => {
  it('says the permission is missing instead of returning an empty list', async () => {
    expect(await createAdapter(api([]), 'chromium').readInventory()).toMatchObject({ status: 'permission_missing' });
  });
  it('distinguishes an API failure from an empty result', async () => {
    const failing = api(['management'], { getAll: async () => { throw new Error('boom'); } });
    expect(await createAdapter(failing, 'chromium').readInventory()).toMatchObject({ status: 'api_error' });
    const empty = api(['management'], { getAll: async () => [] });
    expect(await createAdapter(empty, 'chromium').readInventory()).toMatchObject({ status: 'ok', extensions: [] });
  });
  it('keeps omitted Firefox permission fields as unavailable, not as none', async () => {
    const bare = { id: item.id, name: item.name, version: item.version, type: item.type, installType: item.installType, mayDisable: true };
    const r = await createAdapter(api(['management'], { getAll: async () => [{ ...bare, enabled: false }] }), 'firefox').readInventory();
    if (r.status !== 'ok') throw new Error('expected ok');
    expect(r.extensions[0]?.permissions).toBeNull();
    expect(r.extensions[0]?.hostPermissions).toBeNull();
    expect(r.limitations.map((l) => l.code)).toContain('fields_omitted');
  });
  it('sorts lists, marks itself, and reduces URLs to an origin', async () => {
    const r = await createAdapter(api(['management'], { getAll: async () => [{ ...item, id: 'self', permissions: ['tabs', 'cookies'], updateUrl: 'https://u:p@up.example.com/x?token=1' }] }), 'chromium').readInventory();
    if (r.status !== 'ok') throw new Error('expected ok');
    expect(r.extensions[0]).toMatchObject({ isSelf: true, permissions: ['cookies', 'tabs'], updateOrigin: 'https://up.example.com' });
  });
  it('skips malformed entries and reports that it did', async () => {
    const r = await createAdapter(api(['management'], { getAll: async () => [item, { id: 5 }, null] }), 'chromium').readInventory();
    if (r.status !== 'ok') throw new Error('expected ok');
    expect(r.extensions).toHaveLength(1);
    expect(r.limitations.map((l) => l.code)).toContain('malformed_entries');
  });
});

describe('permissions', () => {
  it('reports each optional permission separately', async () => {
    expect(await createAdapter(api(['management']), 'chromium').permissionState()).toEqual({ management: 'granted', notifications: 'not_granted', alarms: 'not_granted' });
  });
  it('reports alarms as built in on Firefox', async () => {
    const a = api([]);
    a.runtime.getManifest = () => ({ version: '1', permissions: ['storage', 'alarms'], optional_permissions: ['management', 'notifications'] });
    expect((await createAdapter(a, 'firefox').permissionState()).alarms).toBe('mandatory');
  });
});

it('exposes no way to change another extension', () => {
  const adapter = createAdapter(api(['management'], { getAll: async () => [], setEnabled: vi.fn(), uninstall: vi.fn() }), 'chromium');
  expect(Object.keys(adapter).join(' ')).not.toMatch(/enable|uninstall|disable/i);
});
