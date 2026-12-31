import { describe, expect, it } from 'vitest';
import { arrange, CAPACITY, HEIGHT, WIDTH, type MapItem, rings } from '../../src/ui/dashboard/access-map.ts';

const item = (n: number, reach: MapItem['reach'], enabled = true): MapItem => ({ id: `id${n}`, name: `Extension name ${n}`, reach, enabled, urgent: false });
const many = (count: number, reach: MapItem['reach'], from = 0) => Array.from({ length: count }, (_, i) => item(from + i, reach));

describe('access map', () => {
  it('puts wider access closer to the center, and never guesses', () => {
    const r = rings([item(1, 'all_sites'), item(2, 'single_host'), item(3, 'broad_suffix'), item(4, null), item(5, 'unknown'), item(6, 'all_sites', false)]);
    expect(r.rings.map((x) => x.items.map((i) => i.id))).toEqual([['id1'], ['id2', 'id3'], ['id4']]);
    expect(r.silent.map((i) => i.id)).toEqual(['id5']);
    expect(r.off).toBe(1);
  });
  it('does not count the own pages of an extension as a website, and keeps what it cannot read apart', () => {
    // Firefox reports the own pages of every extension as site access.
    const r = rings([item(1, 'browser_pages'), item(2, 'unrecognized'), item(3, 'files')]);
    expect(r.rings.map((x) => x.items.map((i) => i.id))).toEqual([[], ['id3'], ['id1']]);
    expect(r.silent.map((i) => i.id)).toEqual(['id2']);
  });
  it('leaves room for wide letters', () => {
    // Measured in the typeface: 13 letters such as "Reader Helper" take 104 units.
    const [center] = arrange(rings([{ ...item(1, 'all_sites'), name: 'Reader Helper' }]).rings);
    const box = center?.spots[0]?.box;
    expect((box?.right ?? 0) - (box?.left ?? 0)).toBeGreaterThanOrEqual(112);
  });
  it('shows what needs a review first, and groups the rest', () => {
    const items = [...many(9, 'all_sites'), { ...item(99, 'all_sites'), name: 'Zulu', urgent: true }];
    const [center] = arrange(rings(items).rings);
    expect(center?.spots).toHaveLength(CAPACITY[0]);
    expect(center?.spots[0]?.label).toBe('Zulu');
    const last = center?.spots.at(-1);
    expect(last?.item).toBeNull();
    expect(last?.label).toBe(`${10 - (CAPACITY[0] - 1)} more`);
  });
  it('keeps every name readable: no overlap, nothing outside, for every number of extensions', () => {
    for (let a = 0; a <= CAPACITY[0] + 1; a++) for (let b = 0; b <= CAPACITY[1] + 1; b++) for (let c = 0; c <= CAPACITY[2] + 1; c++) {
      const boxes = arrange(rings([...many(a, 'all_sites'), ...many(b, 'single_host', 100), ...many(c, null, 200)]).rings).flatMap((r) => r.spots.map((s) => s.box));
      for (const [i, p] of boxes.entries()) {
        expect(p.left >= 0 && p.right <= WIDTH && p.top >= 0 && p.bottom <= HEIGHT, `${a} ${b} ${c}`).toBe(true);
        for (const q of boxes.slice(i + 1)) expect(p.left < q.right && q.left < p.right && p.top < q.bottom && q.top < p.bottom, `${a} ${b} ${c}`).toBe(false);
      }
    }
  });
});
