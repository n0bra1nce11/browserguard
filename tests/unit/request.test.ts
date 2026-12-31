import { expect, it, vi } from 'vitest';
import { ask } from '../../src/ui/request.ts';

const quick = () => Promise.resolve();
it('asks again when the background service was stopped during a request', async () => {
  const send = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('port closed')).mockResolvedValue({ ok: true, value: 7 });
  expect(await ask(send, { op: 'status' }, quick)).toBe(7);
  expect(send).toHaveBeenCalledTimes(3);
});
it('stops after three tries and says so', async () => {
  const send = vi.fn().mockResolvedValue(undefined);
  await expect(ask(send, { op: 'status' }, quick)).rejects.toThrow(/did not answer/);
  expect(send).toHaveBeenCalledTimes(3);
});
it('does not repeat a request that was answered with a refusal', async () => {
  const send = vi.fn().mockResolvedValue({ ok: false, code: 'x', message: 'No access.' });
  await expect(ask(send, { op: 'status' }, quick)).rejects.toThrow('No access.');
  expect(send).toHaveBeenCalledTimes(1);
});
