// Collection, monitoring and assessment. Nothing important lives only in memory, because
// the browser may stop this context at any time.
import type { BrowserAdapter, LifecycleKind } from '../platform/adapter.ts';
import type { Settings } from '../shared/messages.ts';
import { readPrefs } from '../shared/prefs.ts';
import type { Attempt, Change, ChangeKind, ExtensionRecord, Finding, PermissionStatus, PolicyResult, Preferences, RefreshSource, SnapshotInput, Status } from '../shared/types.ts';
import { cleanText } from '../shared/text.ts';
import type { Store } from '../store/store.ts';

interface Area { get(key: string): Promise<Record<string, unknown>>; set(items: Record<string, unknown>): Promise<void> }
export interface GuardDeps {
  adapter: BrowserAdapter; store: Store; local: Area; session: Area;
  engine: (request: object) => Promise<unknown>; now: () => number; changed: () => void;
  /** Shared with pages, so a restore never overlaps with a refresh. */
  lock?: <T>(work: () => Promise<T>) => Promise<T>;
  /** False if event listeners were added after startup. Browsers forget those on suspension. */
  listening?: boolean;
  wait?: (milliseconds: number) => Promise<void>;
}
export class GuardError extends Error { constructor(readonly code: string, message: string) { super(message); this.name = 'GuardError'; } }

interface LifecycleEvent { kind: LifecycleKind; id: string; at: number }
const ALARM = 'reconcile';
const SETTLE = 1500;
const DAY = 86_400_000;
const CHANGE_WINDOW = 30 * DAY;
const MAX_ASSESSED_CHANGES = 1000;
const EVENT_KIND: Record<LifecycleKind, ChangeKind> = { installed: 'installed', uninstalled: 'no_longer_reported', enabled: 'enabled', disabled: 'disabled' };
const usable = (p: PermissionStatus) => p === 'granted' || p === 'mandatory';

export class Guard {
  private tail: Promise<unknown> = Promise.resolve();
  private prefsTail: Promise<unknown> = Promise.resolve();
  /** Browser events from the last minute that no change has used yet. */
  private events: LifecycleEvent[] = [];

  constructor(private readonly d: GuardDeps) {}

  async prefs(): Promise<Preferences> { return readPrefs((await this.d.local.get('prefs')).prefs); }

  private updatePrefs(patch: Partial<Preferences>): Promise<void> {
    const run = this.prefsTail.then(async () => { await this.d.local.set({ prefs: { ...(await this.prefs()), ...patch } }); });
    this.prefsTail = run.catch(() => undefined);
    return run;
  }
  async saveSettings(values: Settings): Promise<void> {
    await this.updatePrefs(values);
    if ((await this.prefs()).monitoring) await this.schedule();
    this.d.changed();
  }

  /** Work runs one piece at a time, so two refreshes never compare against the same list. */
  private exclusive<T>(work: () => Promise<T>): Promise<T> {
    const locked = () => (this.d.lock ? this.d.lock(work) : work());
    const run = this.tail.then(locked, locked);
    this.tail = run.catch(() => undefined);
    return run;
  }

  refresh(source: RefreshSource): Promise<Attempt> { return this.exclusive(() => this.collect(source)); }
  reassess(): Promise<void> { return this.exclusive(async () => { await this.assess(); this.d.changed(); }); }

  private async collect(source: RefreshSource): Promise<Attempt> {
    const { adapter, store, now } = this.d;
    const at = now();
    if (await adapter.needsRestart()) {
      return { at, status: 'api_unavailable', message: 'The browser has not passed the new access to the background service yet. Use the dashboard to refresh.' };
    }
    const events = this.events.filter((e) => e.at > at - 60_000);
    const prefs = await this.prefs();
    const inventory = await adapter.readInventory();
    const attempt: Attempt = { at, status: inventory.status, message: inventory.status === 'ok' ? '' : inventory.message };
    await store.setMeta('lastAttempt', attempt);
    if (inventory.status !== 'ok') {
      if (prefs.monitoring && inventory.status === 'permission_missing') await store.openCoverage('gap', 'permission_missing', at);
      this.d.changed();
      return attempt;
    }
    await store.closeCoverage('gap', at);
    const previous = (await store.meta<boolean>('baselineNext')) === true ? null : await store.latestSnapshot();
    let extensions = inventory.extensions;
    let changes: Change[] = [];
    if (previous) {
      const diff = (await this.d.engine({ op: 'diff_inventories', before: previous.extensions, after: extensions, beforeAt: previous.confirmedAt })) as { changes: Change[]; extensions: ExtensionRecord[] };
      extensions = diff.extensions;
      changes = diff.changes.map((c) => explain(c, events));
    }
    this.events = this.events.filter((e) => e.at > at - 60_000 && !changes.some((c) => c.extensionId === e.id));
    const snapshot: SnapshotInput = { at, source, browser: { family: adapter.family, ...(await adapter.describeBrowser()) }, permissions: await adapter.permissionState(), extensions, limitations: inventory.limitations };
    await store.commitRefresh({ snapshot, changes, notBefore: previous?.confirmedAt ?? null });
    const fresh = await this.assess();
    await store.prune({ now: at, days: prefs.retentionDays, maxSnapshots: prefs.maxSnapshots, maxChanges: 5000, maxPackages: 50 });
    if (prefs.monitoring) await this.d.local.set({ lastSeen: at });
    if (prefs.notify && source !== 'manual' && source !== 'monitoring_started' && previous && fresh > 0 && usable(snapshot.permissions.notifications)) {
      await adapter.notify('findings', 'BrowserGuard', fresh === 1 ? 'One new finding needs your review.' : `${fresh} new findings need your review.`);
    }
    this.d.changed();
    return attempt;
  }

  /** Applies all rules to stored evidence. Returns how many new findings need attention. */
  private async assess(): Promise<number> {
    const { store, now } = this.d;
    const snapshot = await store.latestSnapshot();
    if (!snapshot) return 0;
    const changes = (await store.changes()).filter((c) => c.at > now() - CHANGE_WINDOW).slice(0, MAX_ASSESSED_CHANGES);
    const result = (await this.d.engine({ op: 'assess', extensions: snapshot.extensions, changes, policies: await store.policies() })) as { findings: Finding[]; policyResults: PolicyResult[] };
    const fresh = new Set(await store.syncFindings(result.findings, now()));
    await store.setMeta('policyResults', result.policyResults);
    await store.setMeta('lastAssessment', now());
    return result.findings.filter((f) => fresh.has(f.id) && (f.severity === 'high' || f.severity === 'medium') && !f.exception).length;
  }

  /** Handles a browser event. Without monitoring consent it does nothing. */
  async lifecycle(kind: LifecycleKind, raw: unknown): Promise<void> {
    if (!(await this.prefs()).monitoring) return;
    // Chromium reports a removal with the identifier alone.
    const id = typeof raw === 'string' ? cleanText(raw) : this.d.adapter.normalize(raw)?.id;
    if (id) this.events = [...this.events, { kind, id, at: this.d.now() }].slice(-500);
    await this.refresh('event');
  }

  async setMonitoring(enabled: boolean): Promise<void> {
    const { adapter, store, local, session, now } = this.d;
    const permissions = await adapter.permissionState();
    if (enabled && !usable(permissions.management)) throw new GuardError('permission_missing', 'Turn on extension access first.');
    await this.updatePrefs({ monitoring: enabled });
    if (enabled) {
      await session.set({ alive: true });
      await local.set({ lastSeen: now() });
      await store.openCoverage('monitoring', 'user', now());
      await this.schedule();
      await this.refresh('monitoring_started');
    } else {
      await adapter.clearAlarm(ALARM);
      await store.closeCoverage('gap', now());
      await store.closeCoverage('monitoring', now());
      this.d.changed();
    }
  }

  private async schedule(): Promise<void> {
    const { adapter } = this.d;
    if (usable((await adapter.permissionState()).alarms)) await adapter.scheduleAlarm(ALARM, (await this.prefs()).intervalMinutes);
  }

  /** Handles the timer. */
  async wake(source: 'startup' | 'alarm'): Promise<void> {
    if (!(await this.prefs()).monitoring) return;
    await this.noteRestart();
    await this.refresh(source);
  }

  /** Records a gap if the browser or this extension was off. A suspended context is not a gap. */
  private async noteRestart(): Promise<void> {
    const { store, session, local, now } = this.d;
    // Session storage is emptied when the browser closes or this extension is turned off.
    if ((await session.get('alive')).alive === true) return;
    await session.set({ alive: true });
    const lastSeen = (await local.get('lastSeen')).lastSeen;
    if (typeof lastSeen === 'number' && lastSeen < now()) await store.addCoverage({ kind: 'gap', from: lastSeen, to: now(), reason: 'not_running' });
    await this.schedule();
  }

  /** Runs each time the context starts. A start can follow events that nothing received. */
  async boot(): Promise<void> {
    if (!(await this.prefs()).monitoring) return;
    await this.noteRestart();
    // The event that caused this start goes first, and at browser start the list needs time to fill.
    await this.d.wait?.(SETTLE);
    await this.refresh('startup');
  }

  async permissionsChanged(): Promise<void> {
    if ((await this.prefs()).monitoring) { await this.schedule(); await this.refresh('permission'); }
    else this.d.changed();
  }

  async status(): Promise<Status> {
    const { adapter, store, now } = this.d;
    const [unreadable, permissions, prefs, snapshot, findings, reviews, changes, coverage] = await Promise.all([adapter.needsRestart(), adapter.permissionState(), this.prefs(), store.latestSnapshot(), store.findings(), store.reviews(), store.changes(), store.coverage()]);
    const effective = prefs.monitoring && usable(permissions.management);
    const settled = new Set(reviews.filter((r) => r.status === 'done' || (r.status === 'accepted_risk' && (r.acceptedUntil === null || r.acceptedUntil > now()))).map((r) => r.findingId));
    const items = snapshot?.extensions.filter((e) => e.type !== 'theme' && !e.isSelf) ?? [];
    return {
      browser: { family: adapter.family, ...(await adapter.describeBrowser()) },
      permissions, prefs, capabilities: await adapter.capabilities(),
      monitoring: { enabled: prefs.monitoring, effective, pending: effective && (unreadable || this.d.listening === false), scheduled: effective && usable(permissions.alarms), since: coverage.find((c) => c.kind === 'monitoring' && c.to === null)?.from ?? null, reason: prefs.monitoring && !effective ? 'permission_missing' : null },
      lastAssessment: snapshot?.confirmedAt ?? null,
      lastAttempt: (await store.meta<Attempt>('lastAttempt')) ?? null,
      counts: {
        extensions: items.length, enabled: items.filter((e) => e.enabled).length,
        review: findings.filter((f) => f.active && (f.finding.severity === 'high' || f.finding.severity === 'medium') && !f.finding.exception && !settled.has(f.id)).length,
        recentChanges: changes.filter((c) => c.at > now() - 7 * DAY).length,
      },
    };
  }
}

/** Adds what a browser event says about a change that the comparison found. */
function explain(change: Change, events: LifecycleEvent[]): Change {
  if (!events.some((e) => e.id === change.extensionId && EVENT_KIND[e.kind] === change.kind)) return change;
  if (change.kind === 'no_longer_reported') return { ...change, kind: 'removed', source: 'browser_event', confidence: 'high', statement: 'The browser reported that this item was removed.' };
  return { ...change, source: 'browser_event' };
}
