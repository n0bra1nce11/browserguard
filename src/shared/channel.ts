// How BrowserGuard's own contexts tell each other that stored data changed.
const NAME = 'browserguard';
export const announceChange = (): void => { const c = new BroadcastChannel(NAME); c.postMessage('changed'); c.close(); };
export function onChange(listener: () => void): () => void {
  const channel = new BroadcastChannel(NAME);
  channel.onmessage = () => { listener(); };
  return () => { channel.close(); };
}
/** One writer of collected data at a time, across the background context and all pages. */
export const withDataLock = async <T>(work: () => Promise<T>): Promise<T> => (await navigator.locks.request('browserguard-data', work)) as T;
