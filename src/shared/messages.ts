// Every message between BrowserGuard's own pages and its background context.
import type { MessageSender } from '../platform/webext.ts';
import { CHOICES } from './prefs.ts';
import type { Preferences } from './types.ts';

export type Request =
  | { v: 1; op: 'status' }
  | { v: 1; op: 'refresh' }
  | { v: 1; op: 'reassess' }
  | { v: 1; op: 'monitoring'; enabled: boolean }
  | { v: 1; op: 'settings'; values: Settings };
/** Everything a person can set directly. Monitoring has its own operation because it needs access. */
export type Settings = Partial<Omit<Preferences, 'monitoring'>>;
export type Response<T = unknown> = { ok: true; value: T } | { ok: false; code: string; message: string };

const PAGES = ['popup.html', 'dashboard.html'];

/** Returns the message if it has exactly a documented shape, otherwise null. */
export function parseRequest(message: unknown): Request | null {
  if (typeof message !== 'object' || message === null || Object.getPrototypeOf(message) !== Object.prototype) return null;
  const m = message as Record<string, unknown>;
  const keys = Object.keys(m).sort().join();
  if (m.v !== 1) return null;
  switch (m.op) {
    case 'status': case 'refresh': case 'reassess':
      return keys === 'op,v' ? { v: 1, op: m.op } : null;
    case 'monitoring':
      return keys === 'enabled,op,v' && typeof m.enabled === 'boolean' ? { v: 1, op: 'monitoring', enabled: m.enabled } : null;
    case 'settings': {
      const values = keys === 'op,v,values' ? parseSettings(m.values) : null;
      return values && { v: 1, op: 'settings', values };
    }
    default:
      return null;
  }
}

function parseSettings(raw: unknown): Settings | null {
  if (typeof raw !== 'object' || raw === null || Object.getPrototypeOf(raw) !== Object.prototype) return null;
  const entries = Object.entries(raw);
  const valid = entries.every(([key, value]) => (key === 'notify' ? typeof value === 'boolean' : Object.hasOwn(CHOICES, key) && (CHOICES[key as keyof typeof CHOICES] as readonly unknown[]).includes(value)));
  return valid && entries.length > 0 ? (Object.fromEntries(entries) as Settings) : null;
}

/** Only BrowserGuard's own pages may send messages. */
export function isTrustedSender(sender: MessageSender, ownId: string, baseUrl: string): boolean {
  if (sender.id !== ownId || typeof sender.url !== 'string' || !sender.url.startsWith(baseUrl)) return false;
  return PAGES.includes(sender.url.slice(baseUrl.length).split(/[?#]/)[0] ?? '');
}
