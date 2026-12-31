// Background entry. Listeners are registered before anything is awaited, because the browser
// starts this context again for an event and only delivers it to listeners that already exist.
import { callEngine, loadEngine } from '../engine/wasm.ts';
import { createAdapter } from '../platform/adapter.ts';
import { webext } from '../platform/webext.ts';
import { announceChange, withDataLock } from '../shared/channel.ts';
import { isTrustedSender, parseRequest, type Request, type Response } from '../shared/messages.ts';
import { claimStore } from '../store/identity.ts';
import { openDatabase, Store } from '../store/store.ts';
import { Guard, GuardError } from './guard.ts';

const api = webext();
const adapter = createAdapter(api, __TARGET__);

/** Set once, during startup. Listeners that are added later work only until the next suspension. */
let listening = false;
let started: Promise<Guard> | null = null;
function guard(): Promise<Guard> {
  started ??= (async () => {
    const db = await openDatabase();
    // A page with a newer schema can close this connection. The next call opens it again.
    db.addEventListener('versionchange', () => { started = null; });
    db.addEventListener('close', () => { started = null; });
    const store = new Store(db);
    await withDataLock(() => claimStore(store, api.storage.local));
    return new Guard({
      adapter, store, local: api.storage.local, session: api.storage.session, now: () => Date.now(), changed: announceChange, lock: withDataLock, listening,
      wait: (ms) => new Promise((resolve) => { setTimeout(resolve, ms); }),
      engine: async (request) => { await loadEngine(api.runtime.getURL('engine.wasm')); return callEngine(request); },
    });
  })().catch((error: unknown) => { started = null; throw error; });
  return started;
}
/** Work without a caller. A failure shows up as an old assessment time, never as an empty result. */
const run = (work: (g: Guard) => Promise<unknown>): void => { guard().then(work).catch(() => undefined); };

const bind = (): boolean => {
  adapter.onAlarm(() => { run((g) => g.wake('alarm')); });
  return adapter.onLifecycle((kind, raw) => { run((g) => g.lifecycle(kind, raw)); });
};
listening = bind();
adapter.onPermissionsChanged(() => { bind(); run((g) => g.permissionsChanged()); });
// These two only make sure that this context starts. boot() below does the work.
api.runtime.onStartup.addListener(() => undefined);
api.runtime.onInstalled.addListener(() => undefined);

async function handle(request: Request): Promise<unknown> {
  const g = await guard();
  switch (request.op) {
    case 'status': return g.status();
    case 'refresh': return g.refresh('manual');
    case 'reassess': return g.reassess();
    case 'monitoring': return g.setMonitoring(request.enabled);
    case 'settings': return g.saveSettings(request.values);
  }
}

api.runtime.onMessage.addListener((message, sender, respond) => {
  if (!isTrustedSender(sender, api.runtime.id, api.runtime.getURL(''))) return false;
  const request = parseRequest(message);
  const reply = (r: Response) => { respond(r); };
  if (!request) { reply({ ok: false, code: 'bad_request', message: 'Unknown request.' }); return false; }
  handle(request).then(
    (value) => { reply({ ok: true, value: value ?? null }); },
    (error: unknown) => { reply(error instanceof GuardError ? { ok: false, code: error.code, message: error.message } : { ok: false, code: 'failed', message: error instanceof Error ? error.message : 'The request failed.' }); },
  );
  return true;
});

run((g) => g.boot());
