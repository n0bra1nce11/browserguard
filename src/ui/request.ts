// How pages talk to the background service.
import type { Request, Response } from '../shared/messages.ts';

export type Message = Request extends infer T ? (T extends unknown ? Omit<T, 'v'> : never) : never;
type Send = (message: unknown) => Promise<unknown>;
const TRIES = 3;
const pause = () => new Promise<void>((resolve) => { setTimeout(resolve, 200); });

/**
 * The browser may stop the service while it works on a request. Then no answer arrives.
 * Every request can safely run twice, so it is sent again, which also starts the service.
 */
export async function ask<T>(send: Send, request: Message, wait: () => Promise<void> = pause): Promise<T> {
  for (let n = 1; n <= TRIES; n++) {
    const r = (await send({ v: 1, ...request }).catch(() => undefined)) as Response<T> | undefined;
    if (r?.ok) return r.value;
    if (r) throw new Error(r.message);
    if (n < TRIES) await wait();
  }
  throw new Error('The background service did not answer. Reload this page.');
}
