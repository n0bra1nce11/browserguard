// @vitest-environment happy-dom
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { expect, it } from 'vitest';
import type { MapItem } from '../../src/ui/dashboard/access-map.ts';
import { AccessMap } from '../../src/ui/dashboard/map-view.tsx';

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
const item = (name: string, reach: MapItem['reach'], more: Partial<MapItem> = {}): MapItem => ({ id: name, name, reach, enabled: true, urgent: false, ...more });
const show = async (items: MapItem[]) => { const host = document.createElement('div'); document.body.append(host); await act(async () => { createRoot(host).render(<AccessMap items={items} />); }); return host; };
const targets = (host: Element, where: string) => [...host.querySelectorAll(`${where} a`)].map((a) => a.getAttribute('href'));

it('links every extension that is drawn, and names all of them in the list', async () => {
  const crowd = Array.from({ length: 9 }, (_, i) => item(`crowd${i}`, 'all_sites'));
  const host = await show([...crowd, item('quiet', null), item('silent', 'unknown'), item('asleep', 'all_sites', { enabled: false })]);
  expect(targets(host, 'svg')).toContain('#/extensions/quiet');
  expect(host.querySelector('svg')?.textContent).toContain('6 more');
  const list = host.querySelector('.reach')?.textContent ?? '';
  for (const c of crowd) expect(list).toContain(c.name);
  expect(list).toContain('Unknown');
  expect(list).toContain('silent');
  expect(list).toContain('Turned off');
  expect(host.querySelector('svg')?.textContent).not.toContain('silent');
});
it('marks an extension that needs a review in words as well', async () => {
  const host = await show([item('loud', 'all_sites', { urgent: true })]);
  expect(host.querySelector('svg a')?.getAttribute('aria-label')).toBe('loud, needs your review');
});
