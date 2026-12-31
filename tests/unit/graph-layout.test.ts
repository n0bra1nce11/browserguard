import { expect, it } from 'vitest';
import { columns } from '../../src/ui/dashboard/graph-layout.ts';

const node = (id: string, kind: string) => ({ id, kind });
it('places every node once, without overlap, in reading order', () => {
  const nodes = [node('r', 'resource'), node('p', 'permission'), node('h', 'host_scope'), node('e1', 'extension'), node('e2', 'extension'), node('s', 'script')];
  const at = columns(nodes, [{ from: 'e1', to: 'p' }, { from: 'p', to: 'r' }, { from: 'e2', to: 's' }, { from: 's', to: 'h' }]);
  const spots = nodes.map((n) => at.get(n.id));
  expect(spots.every(Boolean)).toBe(true);
  expect(new Set(spots.map((s) => `${s?.x},${s?.y}`)).size).toBe(nodes.length);
  expect(at.get('e1')?.x).toBeLessThan(at.get('p')?.x ?? 0);
  expect(at.get('p')?.x).toBeLessThan(at.get('r')?.x ?? 0);
  expect(at.get('e1')?.x).toBe(at.get('e2')?.x);
});
it('leaves no empty column and accepts cycles', () => {
  const at = columns([node('a', 'package'), node('b', 'resource')], [{ from: 'a', to: 'b' }, { from: 'b', to: 'a' }]);
  expect((at.get('b')?.x ?? 0) - (at.get('a')?.x ?? 0)).toBeLessThanOrEqual(230);
});
it('never draws a line through an item it does not connect', () => {
  const kinds: Record<string, string> = { reader: 'extension', quiet: 'extension', guard: 'extension', clipper: 'package', bg: 'script', c: 'script', getAll: 'browser_api', tabs: 'permission', storage: 'permission', management: 'permission', cookies: 'permission', all: 'host_scope', example: 'host_scope', r1: 'resource', r2: 'resource', r3: 'resource', r4: 'resource' };
  const nodes = Object.entries(kinds).map(([id, kind]) => node(id, kind));
  const edges = ['reader tabs', 'reader storage', 'reader all', 'quiet storage', 'guard management', 'guard storage', 'clipper cookies', 'clipper storage', 'clipper example', 'clipper bg', 'clipper c', 'c all', 'bg getAll', 'getAll cookies', 'tabs r1', 'storage r2', 'management r3', 'cookies r4'].map((e) => { const [from = '', to = ''] = e.split(' '); return { from, to }; });
  const at = columns(nodes, edges);
  for (const { from, to } of edges) {
    const a = at.get(from); const b = at.get(to);
    if (!a || !b) throw new Error('missing');
    for (const n of nodes) {
      const c = at.get(n.id);
      if (!c || n.id === from || n.id === to || c.x <= Math.min(a.x, b.x) || c.x >= Math.max(a.x, b.x)) continue;
      const y = a.y + ((b.y - a.y) * (c.x - a.x)) / (b.x - a.x);
      expect(Math.abs(y - c.y), `${from}-${to} through ${n.id}`).toBeGreaterThan(12);
    }
  }
});
