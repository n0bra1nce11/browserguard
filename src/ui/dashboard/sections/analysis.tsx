import { useRef, useState } from 'react';
import type { CodeReference, HostScope, PackageResult, SavedPackage } from '../../../shared/types.ts';
import { BREADTH, when } from '../../../shared/words.ts';
import { Codes, Confirm, Empty, EvidenceList, FilePicker, Limited, Notice, Page, plural, Priority, Select, useAction } from '../../components/parts.tsx';
import { useApp } from '../context.tsx';

const MAX_FILE = 20 * 1024 * 1024;
const size = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
const title = (p: SavedPackage) => `${p.report.manifest?.name ?? p.report.fileName} ${p.report.manifest?.version ?? ''}`.trim();
const CATEGORY: Record<CodeReference['category'], string> = { browser_api: 'Browser functions', dynamic_execution: 'Code created while running', remote_code: 'Code from elsewhere', network: 'Network functions', url_literal: 'Addresses in the code', obfuscation: 'Hard to read code' };
const STATUS = { directory: 'Folder', analyzed: 'Read', hashed_only: 'Fingerprint only', refused: 'Refused', over_limit: 'Too large', damaged: 'Damaged', skipped: 'Skipped', not_reached: 'Not reached' } as const;

export function Analysis({ item }: { item: string | null }) {
  const { data, engine, store, change } = useApp();
  const [progress, setProgress] = useState<{ name: string; done: number; total: number } | null>(null);
  const [failures, setFailures] = useState<{ name: string; message: string }[]>([]);
  const cancel = useRef<AbortController | null>(null);
  const shown = item === null ? undefined : data.packages.find((p) => p.sha256 === item);

  const read = async (files: File[]) => {
    const control = new AbortController();
    cancel.current = control;
    const failed: { name: string; message: string }[] = [];
    for (const file of files.slice(0, 10)) {
      if (control.signal.aborted) break;
      setProgress({ name: file.name, done: 0, total: 0 });
      try {
        if (file.size > MAX_FILE) throw new Error('The file is larger than the 20 MB limit.');
        const result = /\.json$/i.test(file.name)
          ? await engine.call<PackageResult>({ op: 'analyze_manifest', fileName: file.name, text: await file.text() })
          : await engine.analyzePackage<PackageResult>(await file.arrayBuffer(), file.name, { signal: control.signal, onProgress: (done, total) => { setProgress({ name: file.name, done, total }); } });
        await change(() => store.savePackage({ ...result, sha256: result.report.sha256, savedAt: Date.now() }));
      } catch (e) { failed.push({ name: file.name, message: e instanceof Error ? e.message : 'Unknown problem.' }); }
    }
    if (files.length > 10) failed.push({ name: `${files.length - 10} more`, message: 'Only 10 files are read at a time.' });
    setFailures(failed); setProgress(null); cancel.current = null;
  };

  if (shown) return <Report saved={shown} />;
  return <Page title="Manifest and package analysis" intro="Read what an extension file declares and which functions its code names. The code is read as text and never run.">
    {item !== null && <Notice tone="warn">This analysis is no longer stored.</Notice>}
    <FilePicker label="Choose package or manifest files" accept=".zip,.xpi,.crx,.json" multiple busy={progress !== null} onFiles={(files) => { void read(files); }} />
    <p className="muted">ZIP, XPI, CRX or manifest.json, up to 20 MB each. BrowserGuard stores the results but not the file.</p>
    <div role="status">{progress && <div className="progress"><span>Reading {progress.name}</span>{progress.total > 0 ? <progress aria-label={`Reading ${progress.name}`} value={progress.done} max={progress.total} /> : <progress aria-label={`Reading ${progress.name}`} />}<button type="button" onClick={() => { cancel.current?.abort(); }}>Cancel</button></div>}</div>
    {failures.map((f) => <Notice key={f.name} tone="error"><strong>{f.name}</strong> could not be analyzed. {f.message}</Notice>)}
    {data.packages.length === 0 ? <Empty title="No files analyzed yet"><p>Choose a file to see its permissions, scripts and findings.</p></Empty> : <>
      <section><h2>Analyzed files</h2><ul className="rows">{data.packages.map((p) => <li key={p.sha256}><a href={`#/analysis/${p.sha256}`}>{title(p)}</a><span className="sub">{p.report.fileName}{p.report.complete ? '' : ', partly read'}</span><time>{when(p.savedAt)}</time></li>)}</ul></section>
      <Compare />
    </>}
  </Page>;
}

interface Delta { added: string[]; removed: string[] }
interface Comparison {
  identical: boolean; name: { before: string | null; after: string | null }; version: { before: string | null; after: string | null };
  requiredPermissions: Delta; optionalPermissions: Delta; requiredHosts: Delta; optionalHosts: Delta; contentScriptHosts: Delta; references: Delta;
  files: { added: string[]; removed: string[]; changed: string[]; truncated: boolean }; limitations: { code: string; detail: string }[];
}
function Compare() {
  const { data, engine } = useApp();
  const [before, setBefore] = useState('');
  const [after, setAfter] = useState('');
  const [result, setResult] = useState<Comparison | null>(null);
  const action = useAction();
  if (data.packages.length < 2) return null;
  const options = [['', 'Choose a file'], ...data.packages.map((p) => [p.sha256, `${title(p)} (${p.report.fileName})`] as const)] as const;
  const rows: [string, string[]][] = result ? [
    ['New required permissions', result.requiredPermissions.added], ['Required permissions gone', result.requiredPermissions.removed], ['New required site access', result.requiredHosts.added], ['Required site access gone', result.requiredHosts.removed],
    ['New optional permissions', [...result.optionalPermissions.added, ...result.optionalHosts.added]], ['Optional permissions gone', [...result.optionalPermissions.removed, ...result.optionalHosts.removed]],
    ['New sites for content scripts', result.contentScriptHosts.added], ['Sites for content scripts gone', result.contentScriptHosts.removed], ['New code patterns', result.references.added], ['Code patterns gone', result.references.removed],
    ['Files added', result.files.added], ['Files removed', result.files.removed], ['Files changed', result.files.changed],
  ] : [];
  const differences = rows.filter(([, v]) => v.length > 0);
  return <section><h2>Compare two files</h2>
    <div className="filters"><Select label="Earlier package" value={before} options={options} onChange={(v) => { setBefore(v); setResult(null); }} /><Select label="Later package" value={after} options={options} onChange={(v) => { setAfter(v); setResult(null); }} />
      <button type="button" disabled={!before || !after || before === after || action.busy} onClick={() => {
        const find = (sha: string) => data.packages.find((p) => p.sha256 === sha)?.report;
        action.run(async () => { setResult(await engine.call<Comparison>({ op: 'compare_packages', before: find(before), after: find(after) })); return undefined; });
      }}>Compare packages</button></div>
    {action.result}
    {result && <div role="region" aria-label="Comparison">
      <p>Version {result.version.before ?? 'unknown'} to {result.version.after ?? 'unknown'}. {result.identical ? 'The two files are identical.' : differences.length === 0 ? 'BrowserGuard found no difference in what it can read.' : ''}</p>
      <dl className="facts">{differences.map(([k, v]) => <div key={k}><dt>{k}</dt><dd><Codes values={v} /></dd></div>)}</dl>
      {result.limitations.map((l) => <Notice key={l.code} tone="warn">{l.detail}</Notice>)}
    </div>}
  </section>;
}

const Hosts = ({ scopes, none }: { scopes: HostScope[]; none: string }) => (scopes.length === 0 ? <span className="muted">{none}</span> : <Limited className="powers" items={scopes} render={(h, i) => <li key={i}><code>{h.pattern}</code><span>{BREADTH[h.breadth]}</span></li>} />);

function Report({ saved }: { saved: SavedPackage }) {
  const { store, change } = useApp();
  const [asking, setAsking] = useState(false);
  const { report, findings } = saved;
  const m = report.manifest;
  const references = report.scripts.flatMap((s) => s.references.map((r) => ({ ...r, file: s.file })));
  const limits = [...report.limitations, ...(m?.limitations ?? []), ...report.scripts.flatMap((s) => s.limitations.map((l) => ({ ...l, detail: `${s.file}: ${l.detail}` })))];
  return <Page title={title(saved)} intro={m?.description ?? 'The file has no readable description.'} actions={<><a className="button" href="#/analysis">All files</a><button type="button" onClick={() => { setAsking(true); }}>Delete this analysis</button></>}>
    <Confirm open={asking} title="Delete this analysis?" action="Delete" onClose={() => { setAsking(false); }} onConfirm={() => { setAsking(false); location.hash = '#/analysis'; void change(() => store.deletePackage(saved.sha256)); }}><p>You can choose the file again to repeat the analysis.</p></Confirm>
    {!report.complete && <Notice tone="warn">The file was only partly read. See the limits below.</Notice>}
    <p className="muted">This describes the file you chose. It may differ from the version in your browser.</p>
    <section><h2>Findings</h2>{findings.length === 0 ? <p>No rule matched. That does not prove that the file is safe.</p> : findings.map((f) => <details key={f.id}><summary>{f.title} <Priority level={f.severity} /></summary><p>{f.explanation}</p><EvidenceList items={f.evidence} />{f.limitations.map((l) => <p key={l} className="muted">{l}</p>)}<p><strong>Recommended:</strong> {f.recommendation}</p></details>)}</section>
    {m && <section><h2>What the manifest declares</h2><dl className="facts">
      <div><dt>Required permissions</dt><dd><Codes values={m.permissions.required} /></dd></div><div><dt>Optional permissions</dt><dd><Codes values={m.permissions.optional} /></dd></div>
      <div><dt>Required site access</dt><dd><Hosts scopes={m.hosts.required} none="None" /></dd></div><div><dt>Optional site access</dt><dd><Hosts scopes={m.hosts.optional} none="None" /></dd></div>
      <div><dt>Background</dt><dd>{m.background ? <Codes values={m.background.files} none={m.background.kind} /> : 'None'}</dd></div>
      <div><dt>Update address</dt><dd>{m.updateOrigin ?? 'Not set'}</dd></div><div><dt>Claimed identifier</dt><dd>{m.claimedId ? <code>{m.claimedId}</code> : 'None'}</dd></div><div><dt>Manifest version</dt><dd>{m.manifestVersion ?? 'Unknown'}</dd></div>
    </dl>
    {m.contentScripts.length > 0 && <><h3>Scripts that run in web pages</h3><Limited items={m.contentScripts} render={(c, i) => <li key={i}><Codes values={c.scripts} /><Hosts scopes={c.matches} none="No sites" /></li>} className="stack" step={20} /></>}
    {m.webAccessible.length > 0 && <><h3>Files that websites can load</h3><Limited items={m.webAccessible} render={(w, i) => <li key={i}><Codes values={w.resources} /><Hosts scopes={w.matches} none="No sites" /></li>} className="stack" step={20} /></>}
    </section>}
    {report.scripts.length > 0 && <section><h2>What the code names</h2><p>These are names found in {plural(report.scripts.length, 'script')}. <strong>The code was not run</strong>, so nothing here shows that a function was used.</p>
      {references.length === 0 && <p>No patterns found.</p>}
      {(Object.keys(CATEGORY) as CodeReference['category'][]).map((c) => { const hits = references.filter((r) => r.category === c); return hits.length > 0 && <details key={c} open={hits.length < 20}><summary>{CATEGORY[c]} ({hits.length})</summary><Limited className="powers" items={hits} render={(r, i) => <li key={i}><code>{r.name}{r.origin ? ` ${r.origin}` : ''}</code><span>{r.file}, line {r.line}{r.count > 1 ? `, ${r.count} times` : ''}</span></li>} /></details>; })}
    </section>}
    <section><h2>Files</h2><p>{plural(report.entries.length, 'entry', 'entries')}, {size(report.size)} packed, {size(report.inflatedBytes)} unpacked.</p>
      <p className="break">SHA-256 <code>{report.sha256}</code></p>
      <details><summary>Show the list</summary><Limited className="powers" items={report.entries} render={(e, i) => <li key={i}><code>{e.name}</code><span>{STATUS[e.status]}, {size(e.size)}{e.issues.length ? `. ${e.issues.join('. ')}` : ''}</span></li>} /></details></section>
    <section><h2>Limits of this analysis</h2>{limits.length === 0 ? <p>All entries were read within the limits. Static analysis still cannot see behavior.</p> : <Limited className="plain" items={limits} render={(l, i) => <li key={i}>{l.detail}</li>} />}</section>
  </Page>;
}
