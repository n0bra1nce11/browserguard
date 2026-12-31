// Places extensions on rings. The wider the reported site access, the closer to the center.
import type { ScopeBreadth } from '../../shared/types.ts';

export interface MapItem { id: string; name: string; reach: ScopeBreadth | null | 'unknown'; enabled: boolean; urgent: boolean }
export interface Ring { key: 'all' | 'some' | 'none'; label: string; items: MapItem[] }
export interface Box { left: number; right: number; top: number; bottom: number }
/** `item` is null for the spot that stands for the rest of a crowded ring. */
export interface Spot { x: number; y: number; label: string; item: MapItem | null; box: Box }

export const WIDTH = 660;
export const HEIGHT = 620;
export const CENTER = { x: WIDTH / 2, y: HEIGHT / 2 - 5 };
/** Outer edge of each ring, from the center outwards. */
export const EDGES = [142, 222, 304] as const;
export const CAPACITY = [4, 6, 8] as const;
const TRACKS = [84, 180, 273] as const;
const LETTERS = 13;
const LETTER = 8.7;

// The own pages of an extension are not a website. Firefox reports them for every extension.
const group = (reach: MapItem['reach']): Ring['key'] | null => {
  if (reach === 'unknown' || reach === 'unrecognized') return null;
  return reach === 'all_sites' ? 'all' : reach === null || reach === 'browser_pages' ? 'none' : 'some';
};
export function rings(items: readonly MapItem[]): { rings: Ring[]; silent: MapItem[]; off: number } {
  const on = items.filter((i) => i.enabled).sort((a, b) => Number(b.urgent) - Number(a.urgent) || a.name.localeCompare(b.name));
  const of = (key: Ring['key'] | null) => on.filter((i) => group(i.reach) === key);
  return {
    rings: [{ key: 'all', label: 'Every website', items: of('all') }, { key: 'some', label: 'Some sites or files', items: of('some') }, { key: 'none', label: 'No website reported', items: of('none') }],
    silent: of(null),
    off: items.length - on.length,
  };
}

const short = (name: string): string => { const letters = Array.from(name); return letters.length > LETTERS ? `${letters.slice(0, LETTERS - 1).join('').trimEnd()}…` : name; };
const overlap = (a: Box, b: Box): number => Math.max(0, Math.min(a.right, b.right) - Math.max(a.left, b.left)) * Math.max(0, Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top));

function place(ring: Ring, index: number, start: number): Spot[] {
  const capacity = CAPACITY[index] ?? 0;
  const shown: (MapItem | null)[] = ring.items.length > capacity ? [...ring.items.slice(0, capacity - 1), null] : ring.items;
  const track = shown.length === 1 && index === 0 ? 0 : TRACKS[index] ?? 0;
  return shown.map((item, i) => {
    const angle = start + (i * 2 * Math.PI) / shown.length;
    const x = Math.round(CENTER.x + track * Math.cos(angle));
    const y = Math.round(CENTER.y - 8 + track * Math.sin(angle));
    const label = item ? short(item.name) : `${ring.items.length - capacity + 1} more`;
    const half = Math.max(11, (Array.from(label).length * LETTER) / 2);
    return { x, y, label, item, box: { left: x - half, right: x + half, top: y - 11, bottom: y + 32 } };
  });
}

const TURNS = 48;
const clash = (boxes: readonly Box[], others: readonly Box[]): number => boxes.reduce((sum, b, i) => sum + [...others, ...boxes.slice(i + 1)].reduce((n, o) => n + overlap(b, o), 0), 0);

/** Turns the rings until all names fit beside each other. The same list always gives the same picture. */
export function arrange(list: readonly Ring[]): { ring: Ring; spots: Spot[] }[] {
  const turned = list.map((ring, index) => Array.from({ length: ring.items.length ? TURNS : 1 }, (_, turn) => place(ring, index, -Math.PI / 2 + (turn * 2 * Math.PI) / TURNS)));
  // Tries every turn of a ring, together with those further out, and stops at the first perfect fit.
  const fit = (index: number, taken: readonly Box[]): { cost: number; chosen: Spot[][] } => {
    let best: { cost: number; chosen: Spot[][] } = { cost: index < turned.length ? Infinity : 0, chosen: [] };
    for (const spots of turned[index] ?? []) {
      const boxes = spots.map((s) => s.box);
      const own = clash(boxes, taken);
      if (own >= best.cost) continue;
      const rest = fit(index + 1, [...taken, ...boxes]);
      if (own + rest.cost < best.cost) best = { cost: own + rest.cost, chosen: [spots, ...rest.chosen] };
      if (best.cost === 0) break;
    }
    return best;
  };
  const { chosen } = fit(0, []);
  return list.map((ring, index) => ({ ring, spots: chosen[index] ?? [] }));
}
