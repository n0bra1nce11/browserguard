import { useState } from 'react';
import type { ChangeKind, Policy, PolicyCondition, ScopeBreadth, Severity } from '../../../shared/types.ts';
import { BREADTH, CHANGE, SEVERITY } from '../../../shared/words.ts';
import { Check, Confirm, Empty, Field, FilePicker, Notice, Page, saveFile, Select, useAction } from '../../components/parts.tsx';
import { useApp } from '../context.tsx';
import { PolicyResults } from './posture.tsx';

type RuleType = PolicyCondition['type'];
const RULE: Record<RuleType, string> = { not_approved: 'Only approved extensions', permission_denied: 'Deny permissions', permission_not_expected: 'Limit one extension to expected permissions', host_scope_exceeds: 'Limit site access', install_type: 'Flag ways of installation', change: 'Flag changes' };
const describe = (c: PolicyCondition): string => {
  switch (c.type) {
    case 'not_approved': return `Only ${c.approvedIds.length} approved identifiers`;
    case 'permission_denied': return `Denies ${c.permissions.join(', ')}`;
    case 'permission_not_expected': return `${c.extensionId} may only hold ${c.allowedPermissions.join(', ') || 'no permissions'}`;
    case 'host_scope_exceeds': return `Site access up to: ${BREADTH[c.maxBreadth].toLowerCase()}`;
    case 'install_type': return `Flags installation: ${c.installTypes.join(', ')}`;
    case 'change': return `Flags: ${c.kinds.map((k) => CHANGE[k].toLowerCase()).join(', ')}`;
  }
};
const lines = (v: string) => [...new Set(v.split(/[\n,]/).map((x) => x.trim()).filter(Boolean))];

export function Policies() {
  const { data, store, engine, change, send, reload } = useApp();
  const [creating, setCreating] = useState(false);
  const [removing, setRemoving] = useState<Policy | null>(null);
  const action = useAction();
  const importing = useAction();
  const apply = async (work: () => Promise<unknown>) => { await change(work); await send({ op: 'reassess' }); await reload(); };
  /** The engine checks every policy, whether it comes from the form, the editor or a file. */
  const save = async (text: string) => { const policy = await engine.call<Policy>({ op: 'validate_policy', text }); await apply(() => store.savePolicy(policy)); return policy; };
  return <Page title="Policies" intro="Your own rules for extensions. BrowserGuard reports what does not match and never changes an extension." actions={<button type="button" className="primary" onClick={() => { setCreating(true); }}>New policy</button>}>
    {creating && <Create onSave={async (p) => { await save(JSON.stringify(p)); setCreating(false); }} onCancel={() => { setCreating(false); }} />}
    {data.policies.length === 0 ? !creating && <Empty title="No policies yet"><p>For example, you can approve the extensions you have now and get a finding when another one appears.</p></Empty> : <>
      <section><h2>Results</h2><PolicyResults /></section>
      <section><h2>Your policies</h2>{action.result}{data.policies.map((p) => <article key={p.id} className="policy"><h3>{p.name}</h3>{data.policyProblems.filter((x) => x.policyId === p.id).map((x) => <Notice key={x.message} tone="error">This policy is not applied. {x.message}</Notice>)}{p.description && <p>{p.description}</p>}
        <ul className="plain">{p.rules.map((r) => <li key={r.id}>{describe(r.when)}. {SEVERITY[r.severity]}.</li>)}</ul>
        {p.exceptions.length > 0 && <><h4>Exceptions</h4><ul className="plain">{p.exceptions.map((x) => <li key={`${x.extensionId}/${x.ruleId}`}><code>{x.extensionId}</code>: {x.reason} <button type="button" className="quiet" onClick={() => { action.run(async () => { await apply(() => store.savePolicy({ ...p, exceptions: p.exceptions.filter((y) => y !== x) })); return 'Exception removed'; }); }}>Remove exception</button></li>)}</ul></>}
        <div className="actions"><Check label="Active" checked={p.enabled} onChange={(enabled) => { action.run(async () => { await apply(() => store.savePolicy({ ...p, enabled })); return undefined; }); }} />
          <button type="button" onClick={() => { saveFile(`${p.id}.policy.json`, 'application/json', JSON.stringify(p, null, 2)); }}>Export</button><button type="button" onClick={() => { setRemoving(p); }}>Delete policy</button></div>
        <Editor policy={p} onSave={save} />
      </article>)}</section></>}
    <section><h2>Import a policy</h2><FilePicker label="Choose a policy file" accept=".json" onFiles={([file]) => { if (file) importing.run(async () => { if (file.size > 262_144) throw new Error('The policy file is too large.'); const p = await save(await file.text()); return `Policy "${p.name}" imported`; }); }} />
      {importing.result}<p className="muted">A policy with the same identifier is replaced. Policy files hold rules as data and cannot contain code.</p></section>
    <Confirm open={removing !== null} title={`Delete "${removing?.name ?? ''}"?`} action="Delete" onClose={() => { setRemoving(null); }} onConfirm={() => { const p = removing; setRemoving(null); if (p) action.run(async () => { await apply(() => store.deletePolicy(p.id)); return 'Policy deleted'; }); }}><p>Its findings become inactive. Export it first if you want to keep it.</p></Confirm>
  </Page>;
}

function Editor({ policy, onSave }: { policy: Policy; onSave: (text: string) => Promise<Policy> }) {
  const stored = JSON.stringify(policy, null, 2);
  const [base, setBase] = useState(stored);
  const [text, setText] = useState(stored);
  // A change made elsewhere appears here, unless the person has started to edit.
  if (stored !== base) { setBase(stored); if (text === base) setText(stored); }
  const action = useAction();
  return <details><summary>Edit as JSON</summary><Field label={`Policy text for ${policy.name}`}>{(p) => <textarea {...p} className="code" rows={14} spellCheck={false} value={text} onChange={(e) => { setText(e.target.value); }} />}</Field>
    <div className="actions"><button type="button" disabled={action.busy} onClick={() => { action.run(async () => { await onSave(text); return 'Policy saved'; }); }}>Check and save</button>{action.result}</div></details>;
}

function Create({ onSave, onCancel }: { onSave: (p: Policy) => Promise<void>; onCancel: () => void }) {
  const { data } = useApp();
  const installed = (data.snapshot?.extensions ?? []).filter((e) => !e.isSelf);
  const [name, setName] = useState('');
  const [type, setType] = useState<RuleType>('not_approved');
  const [severity, setSeverity] = useState<Severity>('medium');
  const [approved, setApproved] = useState<string[]>(() => installed.map((e) => e.id));
  const [text, setText] = useState('');
  const [target, setTarget] = useState(installed[0]?.id ?? '');
  const [breadth, setBreadth] = useState<ScopeBreadth>('domain_and_subdomains');
  const [types, setTypes] = useState<string[]>(['sideload', 'development']);
  const [kinds, setKinds] = useState<ChangeKind[]>(['installed', 'permissions_expanded']);
  const action = useAction();
  const flip = <T,>(list: T[], v: T, on: boolean) => (on ? [...list, v] : list.filter((x) => x !== v));
  const build = (): Policy => {
    const when: PolicyCondition = {
      not_approved: () => ({ type: 'not_approved' as const, approvedIds: approved }), permission_denied: () => ({ type: 'permission_denied' as const, permissions: lines(text) }),
      permission_not_expected: () => ({ type: 'permission_not_expected' as const, extensionId: target, allowedPermissions: lines(text) }), host_scope_exceeds: () => ({ type: 'host_scope_exceeds' as const, maxBreadth: breadth }),
      install_type: () => ({ type: 'install_type' as const, installTypes: types }), change: () => ({ type: 'change' as const, kinds }),
    }[type]();
    return { schema: 'browserguard.policy/1', id: `policy-${crypto.randomUUID().slice(0, 13)}`, name: name.trim(), description: '', enabled: true, rules: [{ id: 'rule-1', severity, when }], exceptions: [] };
  };
  return <section className="panel"><h2>New policy</h2><form onSubmit={(e) => { e.preventDefault(); action.run(async () => {
    if (!name.trim()) throw new Error('Give the policy a name.');
    if (type === 'not_approved' && installed.length === 0) throw new Error('Refresh your extension list first, then choose what you approve.');
    if (type === 'permission_denied' && lines(text).length === 0) throw new Error('Name at least one permission.');
    if (type === 'permission_not_expected' && !target) throw new Error('Refresh your extension list first, then choose an extension.');
    if ((type === 'install_type' && types.length === 0) || (type === 'change' && kinds.length === 0)) throw new Error('Choose at least one.');
    await onSave(build()); return undefined; }); }}>
    <Field label="Policy name">{(p) => <input {...p} maxLength={80} value={name} onChange={(e) => { setName(e.target.value); }} />}</Field>
    <Select label="Rule" value={type} onChange={(v) => { setType(v); setText(''); }} options={Object.entries(RULE) as [RuleType, string][]} />
    {type === 'not_approved' && <fieldset><legend>Approved extensions</legend>{installed.length === 0 ? <p>No extension list yet, so nothing can be approved here.</p> : installed.map((e) => <Check key={e.id} label={e.name} checked={approved.includes(e.id)} onChange={(on) => { setApproved(flip(approved, e.id, on)); }} />)}</fieldset>}
    {type === 'permission_not_expected' && <Select label="Extension" value={target} onChange={setTarget} options={installed.map((e): [string, string] => [e.id, e.name])} />}
    {(type === 'permission_denied' || type === 'permission_not_expected') && <Field label={type === 'permission_denied' ? 'Permissions, one per line' : 'Allowed permissions, one per line'} hint="Use the names from the Permissions section, such as cookies or tabs.">{(p) => <textarea {...p} rows={4} value={text} onChange={(e) => { setText(e.target.value); }} />}</Field>}
    {type === 'host_scope_exceeds' && <Select label="Widest allowed access" value={breadth} onChange={setBreadth} options={(['single_host', 'domain_and_subdomains', 'broad_suffix'] as const).map((b): [ScopeBreadth, string] => [b, BREADTH[b]])} />}
    {type === 'install_type' && <fieldset><legend>Ways of installation</legend>{[['sideload', 'By other software'], ['development', 'From a developer folder'], ['admin', 'By an administrator'], ['other', 'Another way']].map(([v = '', l = '']) => <Check key={v} label={l} checked={types.includes(v)} onChange={(on) => { setTypes(flip(types, v, on)); }} />)}</fieldset>}
    {type === 'change' && <fieldset><legend>Changes</legend>{(Object.entries(CHANGE) as [ChangeKind, string][]).map(([v, l]) => <Check key={v} label={l} checked={kinds.includes(v)} onChange={(on) => { setKinds(flip(kinds, v, on)); }} />)}</fieldset>}
    <Select label="Priority of findings" value={severity} onChange={setSeverity} options={Object.entries(SEVERITY) as [Severity, string][]} />
    <div className="actions"><button type="submit" className="primary" disabled={action.busy}>Save policy</button><button type="button" onClick={onCancel}>Cancel</button>{action.result}</div>
  </form></section>;
}
