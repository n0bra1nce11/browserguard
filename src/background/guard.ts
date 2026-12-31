// Collection, monitoring and assessment. Nothing important lives only in memory, because
// the browser may stop this context at any time.
import type { BrowserAdapter, LifecycleKind } from '../platform/adapter.ts';
import type { Settings } from '../shared/messages.ts';
import { readPrefs } from '../shared/prefs.ts';
import { needsReview } from '../shared/review.ts';
import type { Attempt, Change, ChangeKind, ExtensionRecord, Finding, FoundChange, InventoryResult, PermissionStatus, PolicyProblem, PolicyResult, Preferences, RefreshSource, SnapshotInput, Status } from '../shared/types.ts';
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
  private settled: Promise<void> | null = null;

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

  /** At browser start the list needs time to fill, so no automatic check starts earlier. */
  private settle(): Promise<void> { return (this.settled ??= this.d.wait?.(SETTLE) ?? Promise.resolve()); }

  async refresh(source: RefreshSource): Promise<Attempt> {
    if (source !== 'manual' && source !== 'monitoring_started') await this.settle();
    return this.exclusive(() => this.collect(source));
  }
  reassess(): Promise<void> { return this.exclusive(async () => { await this.assess(); this.d.changed(); }); }

  private async collect(source: RefreshSource): Promise<Attempt> {
    const { adapter, store, now } = this.d;
    const at = now();
    const prefs = await this.prefs();
    // Consent counts at this moment. It may have ended while this check waited for its turn.
    if (source !== 'manual' && !prefs.monitoring) return { at, status: 'skipped', message: 'Monitoring is off.' };
    if (await adapter.needsRestart()) {
      return { at, status: 'api_unavailable', message: 'The browser has not passed the new access to the background service yet. Use the dashboard to refresh.' };
    }
    const inventory = await adapter.readInventory();
    if (inventory.status !== 'ok') {
      const attempt: Attempt = { at, status: inventory.status, message: inventory.message };
      await store.setMeta('lastAttempt', attempt);
      if (prefs.monitoring && inventory.status === 'permission_missing') await store.openCoverage('gap', 'permission_missing', at);
      this.d.changed();
      return attempt;
    }
    let attempt: Attempt = { at, status: 'ok', message: '' };
    let notice: (() => Promise<unknown>) | null = null;
    try {
      const first = await this.record(source, at, inventory);
      const fresh = await this.assess();
      if (prefs.notify && source !== 'manual' && source !== 'monitoring_started' && !first && fresh > 0 && usable((await adapter.permissionState()).notifications)) {
        notice = () => adapter.notify('findings', 'BrowserGuard', fresh === 1 ? 'One new finding needs your review.' : `${fresh} new findings need your review.`);
      }
    } catch {
      attempt = { at, status: 'assessment_failed', message: 'The list was read, but it could not be compared and assessed completely.' };
    }
    await store.setMeta('lastAttempt', attempt);
    await store.prune({ now: at, days: prefs.retentionDays, maxSnapshots: prefs.maxSnapshots, maxChanges: 5000, maxPackages: 50 });
    if (prefs.monitoring) await this.d.local.set({ lastSeen: at });
    this.d.changed();
    // A message that cannot be shown does not make the check fail.
    await notice?.().catch(() => undefined);
    return attempt;
  }

  /** Compares the list with the previous one and stores both. Returns true for a first list. */
  private async record(source: RefreshSource, at: number, inventory: Extract<InventoryResult, { status: 'ok' }>): Promise<boolean> {
    const { adapter, store } = this.d;
    const events = this.events.filter((e) => e.at > at - 60_000);
    await store.closeCoverage('gap', at);
    const first = (await store.meta<boolean>('baselineNext')) === true;
    const latest = await store.latestSnapshot();
    const previous = latest?.browser.family === adapter.family ? latest : null;
    let extensions = inventory.extensions;
    let changes: FoundChange[] = [];
    if (previous) {
      const diff = (await this.d.engine({ op: 'diff_inventories', before: previous.extensions, after: extensions, beforeAt: previous.confirmedAt })) as { changes: Change[]; extensions: ExtensionRecord[] };
      // This also carries the last known access forward, which a new starting point keeps.
      extensions = diff.extensions;
      const before = new Map(previous.extensions.map((e) => [e.id, e]));
      if (!first) changes = diff.changes.map((c) => since(explain(c, events), before.get(c.extensionId)));
    }
    const snapshot: SnapshotInput = { at, source, browser: { family: adapter.family, ...(await adapter.describeBrowser()) }, permissions: await adapter.permissionState(), extensions, limitations: inventory.limitations };
    await store.commitRefresh({ snapshot, changes, notBefore: first ? null : previous?.confirmedAt ?? null });
    this.events = this.events.filter((e) => e.at > at - 60_000 && !changes.some((c) => c.extensionId === e.id));
    return first || !previous;
  }

  /** Applies all rules to stored evidence. Returns how many new findings need attention. */
  private async assess(): Promise<number> {
    const { store, now } = this.d;
    const snapshot = await store.latestSnapshot();
    if (!snapshot) return 0;
    const changes = (await store.changes()).filter((c) => c.at > now() - CHANGE_WINDOW).slice(0, MAX_ASSESSED_CHANGES);
    const result = (await this.d.engine({ op: 'assess', extensions: snapshot.extensions, changes, policies: await store.policies() })) as { findings: Finding[]; policyResults: PolicyResult[]; policyProblems: PolicyProblem[] };
    const fresh = new Set(await store.syncFindings(result.findings, now()));
    await store.setMeta('policyResults', result.policyResults);
    await store.setMeta('policyProblems', result.policyProblems);
    await store.setMeta('lastAssessment', now());
    const reviews = new Map((await store.reviews()).map((r) => [r.findingId, r]));
    return (await store.findings()).filter((f) => fresh.has(f.id) && needsReview(f, reviews.get(f.id), now())).length;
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
      await this.exclusive(() => store.openCoverage('monitoring', 'user', now()));
      await this.schedule();
      await this.refresh('monitoring_started');
    } else {
      await adapter.clearAlarm(ALARM);
      await this.exclusive(async () => { await store.closeCoverage('gap', now()); await store.closeCoverage('monitoring', now()); });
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
    await this.exclusive(async () => {
      if (typeof lastSeen === 'number' && lastSeen < now() && (await this.prefs()).monitoring) await store.addCoverage({ kind: 'gap', from: lastSeen, to: now(), reason: 'not_running' });
    });
    await this.schedule();
  }

  /** Runs each time the context starts. A start can follow events that nothing received. */
  async boot(): Promise<void> {
    if (!(await this.prefs()).monitoring) return;
    await this.noteRestart();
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
    const reviewed = new Map(reviews.map((r) => [r.findingId, r]));
    const items = snapshot?.extensions.filter((e) => e.type !== 'theme' && !e.isSelf) ?? [];
    return {
      browser: { family: adapter.family, ...(await adapter.describeBrowser()) },
      permissions, prefs, capabilities: await adapter.capabilities(),
      monitoring: { enabled: prefs.monitoring, effective, pending: effective && (unreadable || this.d.listening === false), scheduled: effective && usable(permissions.alarms), since: coverage.find((c) => c.kind === 'monitoring' && c.to === null)?.from ?? null, reason: prefs.monitoring && !effective ? 'permission_missing' : null },
      lastList: snapshot?.confirmedAt ?? null,
      lastAssessment: (await store.meta<number>('lastAssessment')) ?? null,
      lastAttempt: (await store.meta<Attempt>('lastAttempt')) ?? null,
      counts: {
        extensions: items.length, enabled: items.filter((e) => e.enabled).length,
        review: findings.filter((f) => needsReview(f, reviewed.get(f.id), now())).length,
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

/** Access that the browser did not report in the previous list was last known earlier. */
function since(change: Change, before: ExtensionRecord | undefined): FoundChange {
  const about = change.kind === 'permissions_expanded' || change.kind === 'permissions_reduced';
  const unreported = before && (before.permissions === null || before.hostPermissions === null);
  return about && unreported && before.lastKnown ? { ...change, notBefore: before.lastKnown.at } : change;
}
