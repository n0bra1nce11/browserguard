// The only browser API surface BrowserGuard uses. Functions that change other
// extensions are left out on purpose, so calling them does not type-check.
export interface WebExtEvent<A extends unknown[]> {
  addListener(listener: (...args: A) => unknown): void;
  removeListener(listener: (...args: A) => unknown): void;
  hasListener(listener: (...args: A) => unknown): boolean;
}
export interface PermissionSet { permissions?: string[]; origins?: string[] }
export interface MessageSender { id?: string; url?: string }
export interface WebExt {
  runtime: {
    id: string;
    getURL(path: string): string;
    getManifest(): { version: string; permissions?: string[]; optional_permissions?: string[] };
    getBrowserInfo?(): Promise<{ name: string; version: string }>;
    sendMessage(message: unknown): Promise<unknown>;
    onMessage: WebExtEvent<[unknown, MessageSender, (response: unknown) => void]>;
    onInstalled: WebExtEvent<[{ reason: string }]>;
    onStartup: WebExtEvent<[]>;
    openOptionsPage(): Promise<void>;
  };
  permissions: {
    getAll(): Promise<PermissionSet>;
    request(set: { permissions: string[] }): Promise<boolean>;
    remove(set: { permissions: string[] }): Promise<boolean>;
    onAdded: WebExtEvent<[PermissionSet]>;
    onRemoved: WebExtEvent<[PermissionSet]>;
  };
  storage: { local: { get(keys: string | string[]): Promise<Record<string, unknown>>; set(items: Record<string, unknown>): Promise<void>; remove(keys: string | string[]): Promise<void> }; session: { get(keys: string | string[]): Promise<Record<string, unknown>>; set(items: Record<string, unknown>): Promise<void> } };
  management?: {
    getAll(): Promise<unknown[]>;
    getPermissionWarningsById?(id: string): Promise<string[]>;
    onInstalled: WebExtEvent<[unknown]>;
    onUninstalled: WebExtEvent<[unknown]>;
    onEnabled: WebExtEvent<[unknown]>;
    onDisabled: WebExtEvent<[unknown]>;
  };
  notifications?: { create(id: string, options: { type: 'basic'; iconUrl: string; title: string; message: string }): Promise<string> };
  alarms?: { create(name: string, info: { periodInMinutes: number; delayInMinutes?: number }): Promise<void> | void; clear(name: string): Promise<boolean>; onAlarm: WebExtEvent<[{ name: string }]> };
}

export function webext(): WebExt {
  const g = globalThis as unknown as { browser?: WebExt; chrome?: WebExt };
  const api = __TARGET__ === 'firefox' ? g.browser : g.chrome;
  if (!api?.runtime?.id) throw new Error('BrowserGuard must run as an installed extension.');
  return api;
}
