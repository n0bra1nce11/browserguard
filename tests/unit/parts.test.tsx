// @vitest-environment happy-dom
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { expect, it, vi } from 'vitest';
import { Boundary, useAction } from '../../src/ui/components/parts.tsx';

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
const show = async (node: React.ReactNode) => { const host = document.createElement('div'); document.body.append(host); await act(async () => { createRoot(host, { onCaughtError: () => undefined }).render(node); }); return host; };

it('a section that fails shows a message and leaves the rest usable', async () => {
  const Broken = (): React.ReactNode => { throw new Error('bad data'); };
  const host = await show(<><nav>menu</nav><Boundary><Broken /></Boundary></>);
  expect(host.textContent).toContain('menu');
  expect(host.textContent).toContain('This section could not be shown');
});
it('an action does not start twice', async () => {
  const work = vi.fn(() => new Promise<string>(() => undefined));
  const Twice = () => { const a = useAction(); return <button type="button" onClick={() => { a.run(work); a.run(work); }}>go</button>; };
  const host = await show(<Twice />);
  await act(async () => { host.querySelector('button')?.click(); });
  expect(work).toHaveBeenCalledTimes(1);
});
