// Columns from "who" to "what it could reach". The same data always gives the same picture.
const ORDER: Record<string, number> = { evidence_source: 0, extension: 1, package: 1, script: 2, browser_api: 3, permission: 4, host_scope: 4, resource: 5 };
const WIDTH = 230;
const HEIGHT = 58;
const CLEAR = 16;
export interface Spot { x: number; y: number }

export function columns(nodes: readonly { id: string; kind: string }[], edges: readonly { from: string; to: string }[]): Map<string, Spot> {
  const groups = new Map<number, string[]>();
  for (const n of nodes) { const c = ORDER[n.kind] ?? 5; groups.set(c, [...(groups.get(c) ?? []), n.id]); }
  const near = new Map<string, string[]>();
  for (const { from, to } of edges) { near.set(from, [...(near.get(from) ?? []), to]); near.set(to, [...(near.get(to) ?? []), from]); }
  const spots = new Map<string, Spot>();
  [...groups.keys()].sort((a, b) => a - b).forEach((key, column) => {
    const ids = groups.get(key) ?? [];
    // Next to the average height of what is already placed, which keeps lines short.
    const pull = new Map(ids.map((id) => { const ys = (near.get(id) ?? []).flatMap((n) => { const s = spots.get(n); return s ? [s.y] : []; }); return [id, ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length : 0]; }));
    ids.sort((a, b) => (pull.get(a) ?? 0) - (pull.get(b) ?? 0));
    ids.forEach((id, row) => { spots.set(id, { x: column * WIDTH, y: (row - (ids.length - 1) / 2) * HEIGHT }); });
  });
  separate(spots, edges);
  return spots;
}

/**
 * A line that passes behind an item looks like a connection that does not exist. Each column
 * is moved up or down as a whole until its items keep clear of lines that only pass by.
 */
function separate(spots: Map<string, Spot>, edges: readonly { from: string; to: string }[]): void {
  const byColumn = new Map<number, Spot[]>();
  for (const s of spots.values()) byColumn.set(s.x, [...(byColumn.get(s.x) ?? []), s]);
  const lines = edges.flatMap(({ from, to }) => { const a = spots.get(from); const b = spots.get(to); return a && b && a.x !== b.x ? [a.x < b.x ? [a, b] as const : [b, a] as const] : []; });
  for (const [x, items] of byColumn) {
    const crossing = lines.filter(([a, b]) => a.x < x && b.x > x).map(([a, b]) => a.y + ((b.y - a.y) * (x - a.x)) / (b.x - a.x));
    if (crossing.length === 0) continue;
    const room = (shift: number) => Math.min(...items.map((s) => Math.min(...crossing.map((y) => Math.abs(s.y + shift - y)))));
    const span = HEIGHT * (items.length + 6);
    let best = 0;
    for (let shift = 0; shift <= span && room(best) < CLEAR; shift += 6) for (const s of [shift, -shift]) if (room(s) > room(best)) best = s;
    for (const s of items) s.y += best;
  }
}
