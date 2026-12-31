import { useState } from 'react';
import type { Finding, FindingRecord, Nature, Policy, ReviewStatus, Severity } from '../../../shared/types.ts';
import { needsReview, reviewState } from '../../../shared/review.ts';
import { EVIDENCE, NATURE, NO_PROOF, REOPENED, REVIEW, SEVERITY, when } from '../../../shared/words.ts';
import { Empty, EvidenceList, Field, Kind, Limited, localDay, Notice, Page, Priority, Select, Sure, useAction } from '../../components/parts.tsx';
import { useApp } from '../context.tsx';
import { extensionLink, Freshness, NoList } from './shared.tsx';

const RANK = { high: 0, medium: 1, low: 2, info: 3 };
export function Findings({ item }: { item: string | null }) {
  const { data } = useApp();
  const [query, setQuery] = useState('');
  const [level, setLevel] = useState<'all' | Severity>('all');
  const [nature, setNature] = useState<'all' | Nature>('all');
  const [status, setStatus] = useState<'waiting' | 'all' | 'past' | ReviewStatus>('waiting');
  const [now] = useState(() => Date.now());
  const record = item === null ? undefined : data.findings.find((f) => f.id === item);
  if (record) return <Detail key={record.id} id={record.id} />;
  const q = query.trim().toLowerCase();
  const rows = data.findings.filter((entry) => {
    const { id, active, finding: f } = entry;
    const review = data.reviews.get(id);
    if (status === 'past' ? active : !active) return false;
    if (status === 'waiting' && !needsReview(entry, review, now)) return false;
    if (status !== 'waiting' && status !== 'all' && status !== 'past' && reviewState(entry, review, now).status !== status) return false;
    return (level === 'all' || f.severity === level) && (nature === 'all' || f.nature === nature) && (!q || [f.title, f.subject.name, f.ruleId, ...f.evidence.map((e) => e.statement)].some((t) => t.toLowerCase().includes(q)));
  }).sort((a, b) => RANK[a.finding.severity] - RANK[b.finding.severity] || a.finding.subject.name.localeCompare(b.finding.subject.name));
  const state = (f: FindingRecord) => reviewState(f, data.reviews.get(f.id), now);
  return <Page title="Findings" intro="Points that need a decision from you. Priority shows how much access is involved, not how likely harm is.">
    {item !== null && <Notice tone="warn">This finding is no longer stored.</Notice>}
    {!data.snapshot ? <NoList /> : <>
      <Freshness />
      <div className="filters">
        <Field label="Search findings">{(p) => <input {...p} type="search" value={query} onChange={(e) => { setQuery(e.target.value); }} />}</Field>
        <Select label="Status" value={status} onChange={setStatus} options={[['waiting', 'Needs your review'], ['all', 'All active, with low priority'], ...(Object.entries(REVIEW) as [ReviewStatus, string][]), ['past', 'No longer active']]} />
        <Select label="Priority" value={level} onChange={setLevel} options={[['all', 'Any'], ...(Object.entries(SEVERITY) as [Severity, string][])]} />
        <Select label="Kind" value={nature} onChange={setNature} options={[['all', 'Any'], ...(Object.entries(NATURE) as [Nature, [string, string]][]).map(([k, [l]]): [Nature, string] => [k, l])]} />
      </div>
      {rows.length === 0 ? <Empty title="No finding matches"><p>{NO_PROOF}</p></Empty> : <div className="findings"><Limited className="rows" items={rows} render={(f) => <li key={f.id}><a href={`#/findings/${encodeURIComponent(f.id)}`}>{f.finding.title}</a><span className="sub">{f.finding.subject.name}. {NATURE[f.finding.nature][0]}{f.finding.exception !== undefined ? ', policy exception' : ''}{data.reviews.has(f.id) ? `, ${state(f).reopened ? 'open again' : REVIEW[state(f).status].toLowerCase()}` : ''}</span><Priority level={f.finding.severity} /></li>} /></div>}
      <details><summary>What the evidence words mean</summary><dl className="facts">{Object.values(EVIDENCE).map(([l, m]) => <div key={l}><dt>{l}</dt><dd>{m}</dd></div>)}</dl></details>
    </>}
  </Page>;
}

function Detail({ id }: { id: string }) {
  const { data, store, change } = useApp();
  const record = data.findings.find((f) => f.id === id);
  const review = data.reviews.get(id);
  const [status, setStatus] = useState<ReviewStatus>(review?.status ?? 'open');
  const [note, setNote] = useState(review?.note ?? '');
  const [reason, setReason] = useState(review?.reason ?? '');
  const [until, setUntil] = useState(review?.acceptedUntil ? localDay(review.acceptedUntil) : '');
  const [now] = useState(() => Date.now());
  const action = useAction();
  const exception = useAction();
  if (!record) return null;
  const { reopened } = reviewState(record, review, now);
  const f = record.finding;
  return <Page title={f.title} intro={`About ${f.subject.name}`} actions={<a className="button" href="#/findings">All findings</a>}>
    {!record.active && <Notice>This finding no longer applies. It was last seen {when(record.lastSeen)}.</Notice>}
    {reopened && <Notice tone="warn">Your earlier review was "{REVIEW[review?.status ?? 'open']}". The finding is open again because {REOPENED[reopened]}.</Notice>}
    {f.exception !== undefined && <Notice>A policy exception covers this: {f.exception}</Notice>}
    <p className="meta"><Priority level={f.severity} /><Kind nature={f.nature} /><Sure level={f.confidence} /><span>First seen {when(record.firstSeen)}</span></p>
    <p>{f.explanation} {NATURE[f.nature][1]}</p>
    <section><h2>Evidence</h2><EvidenceList items={f.evidence} /></section>
    <section><h2>What this does not show</h2><ul className="plain">{f.limitations.map((l) => <li key={l}>{l}</li>)}<li>It does not show that the extension did anything harmful.</li></ul></section>
    <section><h2>Recommended</h2><p>{f.recommendation}</p><p>BrowserGuard never turns off or removes an extension. You do that on the extension page of your browser.</p>{f.subject.kind === 'extension' && <p><a href={extensionLink(f.subject.id)}>See {f.subject.name}</a></p>}</section>
    {f.nature === 'policy_mismatch' && <section><h2>Allow this one</h2>{f.exception === undefined ? <AddException finding={f} action={exception} /> : <p>You can remove the exception under <a href="#/policies">Policies</a>.</p>}{exception.result}</section>}
    <section><h2>Your review</h2>
      <form onSubmit={(e) => { e.preventDefault(); action.run(async () => { await change(() => store.saveReview({ findingId: id, status, note, reason: status === 'accepted_risk' ? reason : '', acceptedUntil: status === 'accepted_risk' && until ? Date.parse(`${until}T23:59:59`) : null, fingerprint: f.fingerprint }, Date.now())); return 'Review saved'; }); }}>
        <Select label="Review status" value={status} onChange={setStatus} options={Object.entries(REVIEW) as [ReviewStatus, string][]} />
        {status === 'accepted_risk' && <><Field label="Reason for accepting">{(p) => <textarea {...p} rows={2} maxLength={4000} value={reason} onChange={(e) => { setReason(e.target.value); }} />}</Field>
          <Field label="Accept until" hint="Optional. After this day the finding asks for your review again.">{(p) => <input {...p} type="date" value={until} onChange={(e) => { setUntil(e.target.value); }} />}</Field></>}
        <Field label="Reviewer note">{(p) => <textarea {...p} rows={3} maxLength={4000} value={note} onChange={(e) => { setNote(e.target.value); }} />}</Field>
        <div className="actions"><button type="submit" className="primary" disabled={action.busy}>Save review</button>{action.result}</div>
      </form>
      {review && review.history.length > 0 && <details><summary>Review history</summary><ul className="plain">{review.history.map((h) => <li key={h.at}>{when(h.at)}: {REVIEW[h.status]}</li>)}</ul></details>}
    </section>
    <p className="muted">Rule {f.ruleId}, rule set {f.rulesetVersion}, finding {f.id}</p>
  </Page>;
}

function AddException({ finding, action }: { finding: Finding; action: ReturnType<typeof useAction> }) {
  const { data, store, engine, change, send, reload } = useApp();
  const [reason, setReason] = useState('');
  const policy = data.policies.find((p) => p.id === finding.policyId);
  const ruleId = finding.evidence.find((e) => e.source === 'policy')?.location?.split('/')[1];
  if (!policy || !ruleId) return null;
  return <><p>The exception covers the access described here. If that changes, the finding returns.</p><Field label="Reason for the exception">{(p) => <input {...p} maxLength={500} value={reason} onChange={(e) => { setReason(e.target.value); }} />}</Field>
    <div className="actions"><button type="button" disabled={action.busy || reason.trim() === ''} onClick={() => { action.run(async () => { 
      const next: Policy = { ...policy, exceptions: [...policy.exceptions.filter((x) => x.extensionId !== finding.subject.id || x.ruleId !== ruleId), { extensionId: finding.subject.id, ruleId, reason: reason.trim(), fingerprint: finding.fingerprint }] };
      const checked = await engine.call<Policy>({ op: 'validate_policy', text: JSON.stringify(next) });
      await change(() => store.savePolicy(checked)); await send({ op: 'reassess' }); await reload(); return 'Exception saved'; }); }}>Add exception to "{policy.name}"</button></div></>;
}
