// Firefox gives each container its own database, but one shared settings storage. A dashboard
// in a container tab would work on an empty copy, so pages compare a random mark in both.
import type { Store } from './store.ts';

const KEY = 'storeMark';
interface Area { get(key: string): Promise<Record<string, unknown>>; set(items: Record<string, unknown>): Promise<void> }

/** Only the background service calls this, because its database is the main one. */
export async function claimStore(store: Store, local: Area): Promise<void> {
  let mark = await store.meta<string>(KEY);
  if (typeof mark !== 'string') { mark = crypto.randomUUID(); await store.setMeta(KEY, mark); }
  if ((await local.get(KEY))[KEY] !== mark) await local.set({ [KEY]: mark });
}
export async function isMainStore(store: Store, local: Area): Promise<boolean> {
  const mark = await store.meta<string>(KEY);
  return typeof mark === 'string' && (await local.get(KEY))[KEY] === mark;
}
