import { arrange, CENTER, EDGES, HEIGHT, type MapItem, rings, WIDTH } from './access-map.ts';
import { extensionLink } from './links.ts';

const Names = ({ items }: { items: MapItem[] }) => <ul className="names">{items.map((i) => <li key={i.id}><a href={extensionLink(i.id)}>{i.name}</a></li>)}</ul>;

/** The drawing shows the most important names. The list below it holds every extension. */
export function AccessMap({ items }: { items: MapItem[] }) {
  const { rings: list, silent, off } = rings(items);
  const asleep = items.filter((i) => !i.enabled);
  const rows: { key: string; label: string; items: MapItem[] }[] = [...list, { key: 'silent', label: 'Unknown', items: silent }, { key: 'off', label: 'Turned off', items: asleep }];
  return <figure className="map">
    <svg viewBox={`0 0 ${WIDTH} ${HEIGHT}`} role="group" aria-label="Map of extensions by site access. The list below holds the same.">
      {[...EDGES].reverse().map((r, i) => <circle key={r} cx={CENTER.x} cy={CENTER.y} r={r} className={`ring ${['none', 'some', 'all'][i] ?? ''}`} />)}
      {arrange(list).map(({ ring, spots }) => <g key={ring.key} className={`spots ${ring.key}`}>{spots.map((s) => (
        <a key={s.item?.id ?? 'rest'} href={s.item ? extensionLink(s.item.id) : '#/extensions'} aria-label={s.item ? `${s.item.name}${s.item.urgent ? ', needs your review' : ''}` : `${s.label}, ${ring.label}`}>
          <title>{s.item?.name ?? s.label}</title>
          <rect x={s.box.left} y={s.box.top - 4} width={s.box.right - s.box.left} height={s.box.bottom - s.box.top + 4} className="hit" />
          {s.item?.urgent && <circle cx={s.x} cy={s.y} r="14" className="halo" />}
          <circle cx={s.x} cy={s.y} r="9" className={s.item ? 'dot' : 'dot rest'} />
          <text x={s.x} y={s.y + 28} textAnchor="middle">{s.label}</text>
        </a>))}</g>)}
    </svg>
    <figcaption>
      <ul className="reach">{rows.filter((r) => r.items.length > 0 || list.some((x) => x.key === r.key)).map((r) => <li key={r.key} className={r.key}>
        <details><summary><i className="dot" aria-hidden="true" /><span>{r.label}</span><b>{r.key === 'off' ? off : r.items.length}</b></summary>{r.items.length > 0 ? <Names items={r.items} /> : <p className="muted">None</p>}</details>
      </li>)}</ul>
      {items.some((i) => i.enabled && i.urgent) && <p className="muted key"><i className="dot halo" aria-hidden="true" />An outer circle marks an extension that needs your review.</p>}
    </figcaption>
  </figure>;
}
