import { cleanText, originOf } from '../shared/text.ts';
import type { BrowserFamily, Capability, ExtensionRecord, InventoryResult, Limitation, OptionalPermission, PermissionState } from '../shared/types.ts';
import type { WebExt } from './webext.ts';

export const OPTIONAL: readonly OptionalPermission[] = ['management', 'notifications', 'alarms'];
const MAX_ITEMS = 2000;
const MAX_LIST = 1000;
export type LifecycleKind = 'installed' | 'uninstalled' | 'enabled' | 'disabled';

export interface BrowserAdapter {
  readonly family: BrowserFamily;
  describeBrowser(): Promise<{ name: string; version: string }>;
  permissionState(): Promise<PermissionState>;
  capabilities(): Promise<Capability[]>;
  request(permission: OptionalPermission): Promise<boolean>;
  revoke(permission: OptionalPermission): Promise<boolean>;
  readInventory(): Promise<InventoryResult>;
  /**
   * Chromium builds an API object once per context. A context that looked at `management`
   * before access was granted keeps a copy without the list and its events until it restarts.
   */
  needsRestart(): Promise<boolean>;
  normalize(raw: unknown): ExtensionRecord | null;
  onPermissionsChanged(listener: () => void): void;
  /** Registers lifecycle listeners if the management API is present. Returns whether it did. */
  onLifecycle(listener: (kind: LifecycleKind, raw: unknown) => void): boolean;
  onAlarm(listener: (name: string) => void): boolean;
  scheduleAlarm(name: string, minutes: number): Promise<boolean>;
  clearAlarm(name: string): Promise<void>;
  notify(id: string, title: string, message: string): Promise<boolean>;
}

const stringList = (value: unknown): string[] | null =>
  Array.isArray(value) ? [...new Set(value.filter((v): v is string => typeof v === 'string').slice(0, MAX_LIST).map((v) => cleanText(v)))].sort() : null;
const optionalText = (value: unknown): string | null => (typeof value === 'string' && value !== '' ? cleanText(value) : null);

export function createAdapter(api: WebExt, family: BrowserFamily): BrowserAdapter {
  let lifecycleBound = false;
  let alarmBound = false;

  const normalize = (raw: unknown): ExtensionRecord | null => {
    if (typeof raw !== 'object' || raw === null) return null;
    const r = raw as Record<string, unknown>;
    if (typeof r.id !== 'string' || r.id === '' || typeof r.enabled !== 'boolean') return null;
    return {
      id: cleanText(r.id),
      name: cleanText(r.name) || '(no name reported)',
      version: cleanText(r.version, 64),
      versionName: optionalText(r.versionName),
      description: cleanText(r.description, 500),
      enabled: r.enabled,
      disabledReason: r.enabled ? null : optionalText(r.disabledReason),
      type: cleanText(r.type, 64) || 'unknown',
      installType: optionalText(r.installType),
      permissions: stringList(r.permissions),
      hostPermissions: stringList(r.hostPermissions),
      mayDisable: typeof r.mayDisable === 'boolean' ? r.mayDisable : null,
      updateOrigin: originOf(r.updateUrl),
      homepageOrigin: originOf(r.homepageUrl),
      browserWarnings: null,
      isSelf: r.id === api.runtime.id,
      lastKnown: null,
    };
  };

  const permissionState = async (): Promise<PermissionState> => {
    const manifest = api.runtime.getManifest();
    const granted = new Set((await api.permissions.getAll()).permissions ?? []);
    const status = (p: OptionalPermission) =>
      manifest.permissions?.includes(p) ? 'mandatory' as const
        : !manifest.optional_permissions?.includes(p) ? 'unsupported' as const
          : granted.has(p) ? 'granted' as const : 'not_granted' as const;
    return { management: status('management'), notifications: status('notifications'), alarms: status('alarms') };
  };

  const readInventory = async (): Promise<InventoryResult> => {
    const state = await permissionState();
    if (state.management !== 'granted') {
      return { status: 'permission_missing', message: 'Extension access is not granted, so no inventory was read.' };
    }
    const management = api.management;
    if (typeof management?.getAll !== 'function') {
      return { status: 'api_unavailable', message: 'The browser did not provide the management API.' };
    }
    let raw: unknown;
    try {
      raw = await management.getAll();
    } catch {
      return { status: 'api_error', message: 'The browser returned an error while listing extensions.' };
    }
    if (!Array.isArray(raw)) return { status: 'api_error', message: 'The browser returned an unexpected result.' };

    const limitations: Limitation[] = [];
    const byId = new Map<string, ExtensionRecord>();
    let malformed = 0;
    for (const entry of raw.slice(0, MAX_ITEMS)) {
      const record = normalize(entry);
      if (record === null || byId.has(record.id)) malformed += 1;
      else byId.set(record.id, record);
    }
    if (raw.length > MAX_ITEMS) limitations.push({ code: 'inventory_truncated', detail: `Only the first ${MAX_ITEMS} items were read.` });
    if (malformed > 0) limitations.push({ code: 'malformed_entries', detail: `${malformed} item(s) could not be read and were skipped.` });
    const extensions = [...byId.values()].sort((a, b) => a.id.localeCompare(b.id, 'en'));
    const omitted = extensions.filter((e) => e.type !== 'theme' && (e.permissions === null || e.hostPermissions === null)).length;
    if (omitted > 0) limitations.push({ code: 'fields_omitted', detail: `The browser did not report permissions for ${omitted} item(s). ${family === 'firefox' ? 'Firefox leaves them out for disabled add-ons.' : ''}`.trim() });
    limitations.push(family === 'firefox'
      ? { code: 'system_addons_hidden', detail: 'Firefox does not list its built-in system add-ons.' }
      : { code: 'component_extensions_hidden', detail: 'Chromium does not list its built-in component extensions.' });
    limitations.push({ code: 'content_scripts_not_reported', detail: 'The browser does not report which sites an extension reaches through content scripts. Import the package to see them.' });

    if (typeof management.getPermissionWarningsById === 'function') {
      const warnings = management.getPermissionWarningsById.bind(management);
      for (const e of extensions) {
        try {
          e.browserWarnings = stringList(await warnings(e.id));
        } catch {
          e.browserWarnings = null;
        }
      }
    }
    return { status: 'ok', extensions, limitations };
  };

  const needsRestart = async () => (await permissionState()).management === 'granted' && api.management !== undefined && typeof api.management.getAll !== 'function';

  return {
    family,
    normalize,
    needsRestart,
    permissionState,
    readInventory,
    async describeBrowser() {
      if (api.runtime.getBrowserInfo) {
        const info = await api.runtime.getBrowserInfo();
        return { name: cleanText(info.name, 64), version: cleanText(info.version, 64) };
      }
      const data = (navigator as { userAgentData?: { brands?: { brand: string; version: string }[] } }).userAgentData;
      const brands = (data?.brands ?? []).filter((b) => !/not.?a.?brand/i.test(b.brand));
      const brand = brands.find((b) => b.brand !== 'Chromium') ?? brands[0];
      return { name: cleanText(brand?.brand ?? 'Chromium', 64), version: cleanText(brand?.version ?? '', 64) };
    },
    async capabilities() {
      const s = await permissionState();
      const gate = (p: OptionalPermission) => (s[p] === 'granted' || s[p] === 'mandatory' ? 'available' as const : s[p] === 'unsupported' ? 'unsupported' as const : 'needs_permission' as const);
      const firefox = family === 'firefox';
      return [
        { id: 'inventory', label: 'List installed extensions', status: gate('management'), note: firefox ? 'Built-in system add-ons are not listed.' : 'Built-in component extensions are not listed.' },
        { id: 'permissions', label: 'Read reported permissions', status: gate('management'), note: firefox ? 'Access granted now. Not reported for disabled add-ons.' : 'Access active now. Sites reached through content scripts are not included.' },
        { id: 'install_type', label: 'Read how an extension was installed', status: gate('management'), note: 'Normal, development, administrator, sideloaded or other.' },
        { id: 'browser_warnings', label: "Read the browser's own permission warnings", status: firefox ? 'unsupported' : gate('management'), note: firefox ? 'Firefox does not provide these.' : 'The same text the browser shows at install time.' },
        { id: 'disabled_reason', label: 'Read why an extension is disabled', status: firefox ? 'unsupported' : gate('management'), note: firefox ? 'Firefox always reports "unknown".' : 'Only tells whether a permission increase was the cause.' },
        { id: 'lifecycle', label: 'Notice installs, removals and state changes', status: gate('management'), note: 'Only while the browser is running and monitoring is on.' },
        { id: 'reconcile', label: 'Check for changes on a schedule', status: gate('alarms'), note: 'Finds changes that no event reported.' },
        { id: 'notifications', label: 'Show a notification for new findings', status: gate('notifications'), note: 'Off unless you turn it on.' },
        { id: 'manual_import', label: 'Analyze a manifest or package file', status: 'available', note: 'Needs no permission.' },
        { id: 'declared_permissions', label: "Read an installed extension's manifest", status: 'unsupported', note: 'No browser allows this. Import the package instead.' },
        { id: 'runtime_behavior', label: 'See what an extension actually does', status: 'unsupported', note: 'BrowserGuard shows possible access, not activity.' },
        { id: 'browser_settings', label: 'Read protected browser settings', status: 'unsupported', note: 'This would need invasive permissions, so BrowserGuard does not ask.' },
      ];
    },
    request: (permission) => api.permissions.request({ permissions: [permission] }),
    revoke: (permission) => api.permissions.remove({ permissions: [permission] }),
    onPermissionsChanged(listener) {
      api.permissions.onAdded.addListener(() => { listener(); });
      api.permissions.onRemoved.addListener(() => { listener(); });
    },
    onLifecycle(listener) {
      const m = api.management;
      if (lifecycleBound || !m?.onInstalled) return lifecycleBound;
      m.onInstalled.addListener((raw) => { listener('installed', raw); });
      m.onUninstalled.addListener((raw) => { listener('uninstalled', raw); });
      m.onEnabled.addListener((raw) => { listener('enabled', raw); });
      m.onDisabled.addListener((raw) => { listener('disabled', raw); });
      lifecycleBound = true;
      return true;
    },
    onAlarm(listener) {
      if (alarmBound || !api.alarms?.onAlarm) return alarmBound;
      api.alarms.onAlarm.addListener((alarm) => { listener(alarm.name); });
      alarmBound = true;
      return true;
    },
    async scheduleAlarm(name, minutes) {
      if (!api.alarms) return false;
      await api.alarms.create(name, { periodInMinutes: minutes, delayInMinutes: minutes });
      return true;
    },
    async clearAlarm(name) { await api.alarms?.clear(name); },
    async notify(id, title, message) {
      if (!api.notifications) return false;
      await api.notifications.create(id, { type: 'basic', iconUrl: api.runtime.getURL('icons/icon-128.png'), title, message });
      return true;
    },
  };
}
