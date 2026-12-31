import { type ComponentType, StrictMode, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { Icon, type IconName } from '../components/icon.tsx';
import { Boundary, Notice } from '../components/parts.tsx';
import { AppProvider, useApp } from './context.tsx';
import { Access } from './sections/access.tsx';
import { Analysis } from './sections/analysis.tsx';
import { Extensions } from './sections/extensions.tsx';
import { Findings } from './sections/findings.tsx';
import { History } from './sections/history.tsx';
import { Overview } from './sections/overview.tsx';
import { PermissionCenter } from './sections/permission-center.tsx';
import { Permissions } from './sections/permissions.tsx';
import { Policies } from './sections/policies.tsx';
import { Posture } from './sections/posture.tsx';
import { Reports } from './sections/reports.tsx';
import { Settings } from './sections/settings.tsx';

export type Section = ComponentType<{ item: string | null }>;
const GROUPS: [group: string, sections: [id: IconName, title: string, view: Section][]][] = [
  ['Installed', [['overview', 'Overview', Overview], ['extensions', 'Extensions', Extensions], ['permissions', 'Permissions', Permissions], ['access', 'Access relationships', Access]]],
  ['Files', [['analysis', 'Manifest and package analysis', Analysis]]],
  ['Review', [['findings', 'Findings', Findings], ['history', 'History', History], ['policies', 'Policies', Policies], ['posture', 'Browser security posture', Posture], ['reports', 'Reports', Reports]]],
  ['BrowserGuard', [['permission-center', 'Permission center', PermissionCenter], ['settings', 'Settings', Settings]]],
];
const ALL = GROUPS.flatMap(([, s]) => s);

function parseRoute(hash: string): { id: IconName; item: string | null } {
  const [id = '', item] = hash.replace(/^#\//, '').split('/');
  let decoded: string | null = null;
  try { decoded = item ? decodeURIComponent(item) : null; } catch { /* a damaged link opens the section itself */ }
  const known = ALL.find(([k]) => k === id)?.[0];
  return known ? { id: known, item: decoded } : { id: 'overview', item: null };
}

function Shell() {
  const { data, problem } = useApp();
  const [route, setRoute] = useState(() => ({ ...parseRoute(location.hash), scroll: 0, first: true }));
  const place = useRef('');
  const scrolls = useRef(new Map<string, number>());
  useEffect(() => {
    // Each entry of the browser history gets a mark. A known mark means that the person went back.
    const mark = () => { const known = (history.state as { place?: string } | null)?.place; place.current = known ?? crypto.randomUUID(); if (!known) history.replaceState({ place: place.current }, ''); return known; };
    const follow = () => {
      scrolls.current.set(place.current, scrollY);
      const known = mark();
      setRoute({ ...parseRoute(location.hash), scroll: known ? scrolls.current.get(known) ?? 0 : 0, first: false });
    };
    // A file that misses its target would otherwise replace this page.
    const ignore = (e: Event) => { e.preventDefault(); };
    history.scrollRestoration = 'manual'; mark();
    addEventListener('hashchange', follow); addEventListener('dragover', ignore); addEventListener('drop', ignore);
    return () => { removeEventListener('hashchange', follow); removeEventListener('dragover', ignore); removeEventListener('drop', ignore); };
  }, []);
  useLayoutEffect(() => {
    if (route.first) return;
    document.querySelector<HTMLElement>('h1')?.focus({ preventScroll: true });
    window.scrollTo(0, route.scroll);
  }, [route]);
  const View = ALL.find(([id]) => id === route.id)?.[2] ?? Overview;
  useEffect(() => { document.title = `${ALL.find(([id]) => id === route.id)?.[1] ?? ''} · BrowserGuard`; }, [route.id]);
  return <div className="shell">
    <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById('main')?.focus(); }}>Skip to content</a>
    <nav aria-label="Sections">
      <p className="brand"><img src="icons/icon-32.png" alt="" width="28" height="28" />BrowserGuard</p>
      {GROUPS.map(([group, sections]) => <div key={group} className="group"><p>{group}</p><ul>{sections.map(([id, title]) => (
        <li key={id}><a href={`#/${id}`} aria-current={id === route.id ? 'page' : undefined}><Icon name={id} /><span>{title}</span>{id === 'findings' && data.status.counts.review > 0 && <span className="count" aria-label={`, ${data.status.counts.review} need review`}>{data.status.counts.review}</span>}</a></li>
      ))}</ul></div>)}
    </nav>
    <main id="main" tabIndex={-1}>{problem && <Notice tone="error">The newest data could not be read, so this page may be out of date. {problem}</Notice>}
      <Boundary place={`${route.id}/${route.item ?? ''}`}><View key={route.id} item={route.item} /></Boundary></main>
  </div>;
}

const root = document.getElementById('root');
if (root) {
  createRoot(root).render(<StrictMode><AppProvider
    loading={<main className="wait"><h1>BrowserGuard</h1><p role="status">Opening your local data.</p></main>}
    failed={(message) => <main className="wait"><h1>BrowserGuard could not open its data</h1><Notice tone="error">{message}</Notice><p>Nothing was deleted. Reload the page to try again.</p><button type="button" onClick={() => { location.reload(); }}>Reload</button></main>}
  ><Shell /></AppProvider></StrictMode>);
}
