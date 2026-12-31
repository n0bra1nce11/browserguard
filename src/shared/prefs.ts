import type { Preferences } from './types.ts';

export const DEFAULTS: Preferences = { monitoring: false, intervalMinutes: 60, notify: false, theme: 'system', retentionDays: 180, maxSnapshots: 100 };
export const CHOICES = { intervalMinutes: [15, 60, 240, 1440], retentionDays: [30, 90, 180, 365], maxSnapshots: [25, 100, 250], theme: ['system', 'light', 'dark'] } as const;

/** Reads stored preferences. Anything missing or invalid falls back to its default. */
export function readPrefs(raw: unknown): Preferences {
  const r = (typeof raw === 'object' && raw !== null ? raw : {}) as Record<string, unknown>;
  const pick = <T>(options: readonly T[], v: unknown, fallback: T): T => (options.includes(v as T) ? (v as T) : fallback);
  return {
    monitoring: r.monitoring === true,
    intervalMinutes: pick<number>(CHOICES.intervalMinutes, r.intervalMinutes, DEFAULTS.intervalMinutes),
    notify: r.notify === true,
    theme: pick<Preferences['theme']>(CHOICES.theme, r.theme, DEFAULTS.theme),
    retentionDays: pick<number>(CHOICES.retentionDays, r.retentionDays, DEFAULTS.retentionDays),
    maxSnapshots: pick<number>(CHOICES.maxSnapshots, r.maxSnapshots, DEFAULTS.maxSnapshots),
  };
}
