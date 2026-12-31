import cytoscape from 'cytoscape';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { EvidenceKind, EvidenceSource, Limitation } from '../../../shared/types.ts';
import { EVIDENCE } from '../../../shared/words.ts';
import { Empty, Limited, Notice, Page, Select } from '../../components/parts.tsx';
import { useApp } from '../context.tsx';
import { columns } from '../graph-layout.ts';
import { Freshness } from './shared.tsx';

interface GraphNode { id: string; kind: string; label: string; origin: string; detail: string | null }
interface GraphEdge { from: string; to: string; relation: string; evidence: EvidenceKind; source: EvidenceSource; statement: string; potential: boolean }
interface Graph { nodes: GraphNode[]; edges: GraphEdge[]; truncated: boolean; limitations: Limitation[] }
const KIND: Record<string, [label: string, shape: cytoscape.Css.NodeShape]> = {
  extension: ['Installed extension', 'round-rectangle'], package: ['Analyzed file', 'cut-rectangle'], permission: ['Permission', 'ellipse'], resource: ['What it could reach', 'hexagon'],
  host_scope: ['Sites', 'diamond'], script: ['Script', 'rectangle'], browser_api: ['Browser function', 'triangle'], evidence_source: ['Where this comes from', 'vee'],
};
const MAX_DRAWN = 150;

export const Access = ({ item }: { item: string | null }) => <Relationships key={item ?? ''} item={item} />;
function Relationships({ item }: { item: string | null }) {
  const { data, engine } = useApp();
  const known = item !== null && (item.startsWith('extension:') ? data.snapshot?.extensions.some((e) => `extension:${e.id}` === item) : data.packages.some((p) => `package:${p.sha256}` === item)) === true;
  const [root, setRoot] = useState(known ? item : 'all');
  const [permission, setPermission] = useState('all');
  const [depth, setDepth] = useState(3);
  const [graph, setGraph] = useState<Graph | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const extensions = data.snapshot?.extensions;
  const packages = data.packages;

  useEffect(() => {
    let left = false;
    const holds = (names: string[] | null | undefined) => permission === 'all' || names?.includes(permission) === true;
    engine.call<Graph>({
      op: 'build_graph', depth, maxNodes: root === 'all' ? 400 : 800, root: root === 'all' ? null : root,
      extensions: (extensions ?? []).filter((e) => e.type !== 'theme' && holds(e.permissions)), packages: packages.map((p) => p.report).filter((p) => holds([...(p.manifest?.permissions.required ?? []), ...(p.manifest?.permissions.optional ?? [])])),
    }).then((g) => { if (!left) {
      // The same result keeps the drawing, with the zoom and the choice that the person made.
      setGraph((old) => (JSON.stringify(old) === JSON.stringify(g) ? old : g)); setError(null);
      setSelected((s) => (g.nodes.some((n) => n.id === s) ? s : null));
    } }, (e: unknown) => { if (!left) setError(e instanceof Error ? e.message : 'The graph could not be built.'); });
    return () => { left = true; };
  }, [engine, extensions, packages, root, permission, depth]);

  const permissions = useMemo(() => [...new Set((extensions ?? []).flatMap((e) => e.permissions ?? []))].sort(), [extensions]);
  const roots: [string, string][] = [['all', 'Everything'], ...(extensions ?? []).filter((e) => e.type !== 'theme').map((e): [string, string] => [`extension:${e.id}`, e.name]), ...packages.map((p): [string, string] => [`package:${p.sha256}`, `File: ${p.report.manifest?.name ?? p.report.fileName} ${p.report.manifest?.version ?? ''}`.trim()])];
  const labels = new Map(graph?.nodes.map((n) => [n.id, n]));
  const edges = (graph?.edges ?? []).filter((e) => selected === null || e.from === selected || e.to === selected);
  const chosen = selected === null ? null : labels.get(selected);

  return <Page title="Access relationships" intro="How extensions, permissions, sites and scripts connect. Dashed lines show what could happen, not what did.">
    {!extensions && packages.length === 0 ? <Empty title="Nothing to connect yet"><p>Refresh your extension list or analyze a file first.</p></Empty> : <>
      <Freshness />
      {item !== null && !known && <Notice tone="warn">The item from this link is no longer in the list. All items are shown.</Notice>}
      <div className="filters">
        <Select label="Show" value={root} options={roots} onChange={setRoot} />
        <Select label="Holding permission" value={permission} options={[['all', 'Any'], ...permissions.map((p): [string, string] => [p, p])]} onChange={setPermission} />
        <Select label="Steps from the start" value={depth} options={[[1, '1'], [2, '2'], [3, '3'], [4, '4'], [6, '6']]} onChange={setDepth} />
      </div>
      {error && <Notice tone="error">{error}</Notice>}
      {graph && (graph.nodes.length === 0 ? <Empty title="No relationships match" /> : <>
        {graph.limitations.map((l) => <Notice key={l.code} tone="warn">{l.detail}</Notice>)}
        {graph.nodes.length > MAX_DRAWN ? <Notice>The drawing is left out because it would hold {graph.nodes.length} items. Choose one extension to see it. The list below is complete{graph.truncated ? ' up to the limit' : ''}.</Notice> : <Drawing graph={graph} selected={selected} onSelect={setSelected} />}
        <section><h2>{chosen ? `Connections of ${chosen.label}` : 'All connections'}</h2>
          {chosen && <p>{KIND[chosen.kind]?.[0]}. {chosen.detail} <button type="button" className="quiet" onClick={() => { setSelected(null); }}>Show all connections</button></p>}
          <Limited className="links" items={edges} render={(e) => <li key={`${e.from}|${e.relation}|${e.to}`}><button type="button" className="quiet" onClick={() => { setSelected(e.from); }}>{labels.get(e.from)?.label ?? e.from}</button><span aria-hidden="true">{e.potential ? '⇢' : '→'}</span><button type="button" className="quiet" onClick={() => { setSelected(e.to); }}>{labels.get(e.to)?.label ?? e.to}</button><span className="sub"><strong className={`tag ${e.evidence}`}>{EVIDENCE[e.evidence][0]}</strong> {e.statement}{e.potential ? ' Possible, not observed.' : ''}</span></li>} />
        </section>
      </>)}
    </>}
  </Page>;
}

function Drawing({ graph, selected, onSelect }: { graph: Graph; selected: string | null; onSelect: (id: string | null) => void }) {
  const box = useRef<HTMLDivElement>(null);
  const view = useRef<cytoscape.Core | null>(null);
  const [theme, setTheme] = useState(0);
  useEffect(() => {
    const again = () => { setTheme((n) => n + 1); };
    const media = matchMedia('(prefers-color-scheme: dark)');
    const observer = new MutationObserver(again);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    media.addEventListener('change', again);
    return () => { observer.disconnect(); media.removeEventListener('change', again); };
  }, []);
  useEffect(() => {
    if (!box.current) return;
    // The canvas cannot read CSS variables, so resolved colors are taken from small probes.
    const color = (name: string) => { const probe = document.createElement('i'); probe.className = `probe-${name}`; box.current?.append(probe); const c = getComputedStyle(probe).color; probe.remove(); return c; };
    const [ink, line, accent, surface, muted] = ['ink', 'line', 'accent', 'surface', 'muted'].map(color) as [string, string, string, string, string];
    // The list says where each fact comes from. In the drawing those lines would only add clutter.
    const nodes = graph.nodes.filter((n) => n.kind !== 'evidence_source');
    const ids = new Set(nodes.map((n) => n.id));
    const edges = graph.edges.filter((e) => ids.has(e.from) && ids.has(e.to));
    const spots = columns(nodes, edges);
    const cy = cytoscape({
      container: box.current, minZoom: 0.2, maxZoom: 2, autoungrabify: false, boxSelectionEnabled: false,
      elements: [...nodes.map((n) => ({ position: { ...(spots.get(n.id) ?? { x: 0, y: 0 }) }, data: { id: n.id, label: n.label.length > 32 ? `${n.label.slice(0, 31)}…` : n.label, shape: KIND[n.kind]?.[1] ?? 'ellipse', main: n.kind === 'extension' || n.kind === 'package' ? 1 : 0 } })), ...edges.map((e, i) => ({ data: { id: `edge${i}`, source: e.from, target: e.to, style: e.potential ? 'dashed' : 'solid' } }))],
      style: [
        { selector: 'node', style: { label: 'data(label)', shape: 'data(shape)' as never, width: 18, height: 18, 'background-color': surface, 'border-width': 1.5, 'border-color': muted, color: ink, 'font-size': 11, 'font-family': '"Schibsted Grotesk", system-ui, sans-serif', 'text-valign': 'bottom', 'text-margin-y': 4, 'text-background-color': surface, 'text-background-opacity': 0.85, 'text-background-padding': '2px' } },
        { selector: 'node[main = 1]', style: { width: 28, height: 22, 'background-color': accent, 'border-color': accent, 'font-size': 13, 'font-weight': 'bold' } },
        { selector: 'edge', style: { width: 1.2, 'line-color': line, 'target-arrow-color': line, 'target-arrow-shape': 'triangle', 'arrow-scale': 0.8, 'curve-style': 'bezier', 'line-style': 'data(style)' as never } },
        { selector: '.near', style: { 'line-color': accent, 'target-arrow-color': accent, 'border-color': accent, width: 2 } }, { selector: 'node.near', style: { width: 24, height: 24 } }, { selector: '.far', style: { opacity: 0.25 } },
      ],
      layout: { name: 'preset', padding: 28 },
    });
    cy.on('tap', (e) => { onSelect(e.target === cy ? null : (e.target as cytoscape.SingularElementReturnValue).isNode() ? (e.target as cytoscape.NodeSingular).id() : null); });
    view.current = cy;
    return () => { view.current = null; cy.destroy(); };
  }, [graph, onSelect, theme]);
  useEffect(() => {
    const cy = view.current;
    if (!cy) return;
    cy.elements().removeClass('near far');
    if (selected !== null) { const near = cy.getElementById(selected).closedNeighborhood(); near.addClass('near'); cy.elements().difference(near).addClass('far'); }
  }, [selected, graph, theme]);
  const zoom = (by: number) => { const cy = view.current; if (cy) cy.zoom({ level: cy.zoom() * by, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } }); };
  return <figure className="graph-box">
    <div ref={box} className="graph" aria-hidden="true" />
    <figcaption><ul className="legend">{Object.entries(KIND).filter(([k]) => k !== 'evidence_source' && graph.nodes.some((n) => n.kind === k)).map(([k, [label]]) => <li key={k}><i className={`shape is-${k}`} aria-hidden="true" />{label}</li>)}</ul>
      <span className="actions"><button type="button" aria-label="Zoom in" onClick={() => { zoom(1.3); }}>+</button><button type="button" aria-label="Zoom out" onClick={() => { zoom(1 / 1.3); }}>−</button><button type="button" onClick={() => { view.current?.fit(undefined, 24); }}>Fit</button></span></figcaption>
    <p className="muted">The list below holds the same connections in text.</p>
  </figure>;
}
