import { Component, type ReactNode, useEffect, useId, useRef, useState } from 'react';
import type { Confidence, Evidence, Nature, Severity } from '../../shared/types.ts';
import { CONFIDENCE, EVIDENCE, NATURE, SEVERITY } from '../../shared/words.ts';

export function Page({ title, intro, actions, children }: { title: string; intro: string; actions?: ReactNode; children: ReactNode }) {
  return <>
    <header className="page-head"><div><h1 tabIndex={-1}>{title}</h1><p>{intro}</p></div>{actions && <div className="actions">{actions}</div>}</header>
    {children}
  </>;
}
export const Notice = ({ tone = 'plain', children }: { tone?: 'plain' | 'warn' | 'error' | 'good'; children: ReactNode }) => <div className={`notice ${tone}`} role={tone === 'error' ? 'alert' : undefined}>{children}</div>;
export const Empty = ({ title, children }: { title: string; children?: ReactNode }) => <div className="empty"><h2>{title}</h2>{children}</div>;
/** Priority is always written out. The mark only repeats it. */
export const Priority = ({ level }: { level: Severity }) => <span className={`priority ${level}`}><span className="mark" aria-hidden="true" />{SEVERITY[level]}</span>;
export const Kind = ({ nature }: { nature: Nature }) => <span title={NATURE[nature][1]}>{NATURE[nature][0]}</span>;
export const Sure = ({ level }: { level: Confidence }) => <span>{CONFIDENCE[level]}</span>;

export function EvidenceList({ items }: { items: Evidence[] }) {
  return <ul className="evidence">{items.map((e, i) => <li key={i} className={e.kind}><strong title={EVIDENCE[e.kind][1]}>{EVIDENCE[e.kind][0]}</strong><span>{e.statement}{e.location && <code> {e.location}</code>}</span></li>)}</ul>;
}
export const Codes = ({ values, none = 'None' }: { values: readonly string[] | null; none?: string }) =>
  values === null ? <span className="muted">Not reported</span> : values.length === 0 ? <span className="muted">{none}</span> : <Limited items={values} render={(v) => <li key={v}><code>{v}</code></li>} className="codes" />;

/** Keeps the rest of the page usable if one section fails. Another place in the dashboard starts it again. */
export class Boundary extends Component<{ children: ReactNode; place?: string }, { failed: boolean }> {
  override state = { failed: false };
  static getDerivedStateFromError(): { failed: boolean } { return { failed: true }; }
  override componentDidUpdate(before: { place?: string }): void { if (this.state.failed && before.place !== this.props.place) this.setState({ failed: false }); }
  override render(): ReactNode {
    if (!this.state.failed) return this.props.children;
    return <Page title="This section could not be shown" intro="Something in the stored data was not as expected."><Notice tone="error">Nothing was changed or deleted. You can open another section, or reload the page. If it happens again, download a backup in Settings before you delete anything.</Notice><button type="button" onClick={() => { location.reload(); }}>Reload</button></Page>;
  }
}
/** Long lists start short, so an unusual package cannot flood the page. */
export function Limited<T>({ items, render, className, step = 100 }: { items: readonly T[]; render: (item: T, index: number) => ReactNode; className?: string; step?: number }) {
  const [shown, setShown] = useState(step);
  return <><ul className={className}>{items.slice(0, shown).map(render)}</ul>{items.length > shown && <button type="button" className="quiet" onClick={() => { setShown(shown + step); }}>Show more ({items.length - shown} left)</button>}</>;
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: (props: { id: string; 'aria-describedby'?: string }) => ReactNode }) {
  const id = useId();
  return <div className="field"><label htmlFor={id}><span className="label">{label}</span></label>{hint && <p id={`${id}-hint`} className="hint">{hint}</p>}{children({ id, ...(hint ? { 'aria-describedby': `${id}-hint` } : {}) })}</div>;
}
export const Check = ({ label, checked, onChange }: { label: string; checked: boolean; onChange: (value: boolean) => void }) => <label className="check"><input type="checkbox" checked={checked} onChange={(e) => { onChange(e.target.checked); }} /><span className="label">{label}</span></label>;
export function Select<T extends string | number>({ label, hint, value, options, onChange }: { label: string; hint?: string; value: T; options: readonly (readonly [T, string])[]; onChange: (value: T) => void }) {
  return <Field label={label} {...(hint ? { hint } : {})}>{(p) => <select {...p} value={value} onChange={(e) => { const hit = options.find(([v]) => String(v) === e.target.value); if (hit) onChange(hit[0]); }}>{options.map(([v, text]) => <option key={v} value={v}>{text}</option>)}</select>}</Field>;
}

export function FilePicker({ label, accept, multiple = false, busy = false, onFiles }: { label: string; accept: string; multiple?: boolean; busy?: boolean; onFiles: (files: File[]) => void }) {
  const [over, setOver] = useState(false);
  return <label className={`drop${over ? ' over' : ''}`} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => { setOver(false); }}
    onDrop={(e) => { e.preventDefault(); setOver(false); if (!busy) onFiles([...e.dataTransfer.files]); }}>
    <span className="label">{label}</span><span className="hint">You can also drop files here. They stay on this device.</span>
    <input type="file" aria-label={label} accept={accept} multiple={multiple} disabled={busy} onChange={(e) => { const files = [...(e.target.files ?? [])]; e.target.value = ''; if (files.length) onFiles(files); }} />
  </label>;
}

export function Confirm({ open, title, action, onConfirm, onClose, children }: { open: boolean; title: string; action: string; onConfirm: () => void; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => { const d = ref.current; if (open && !d?.open) d?.showModal(); else if (!open && d?.open) d.close(); }, [open]);
  return <dialog ref={ref} aria-labelledby={id} onClose={onClose}><h2 id={id}>{title}</h2>{children}<div className="actions"><button type="button" onClick={onClose}>Cancel</button><button type="button" className="danger" onClick={onConfirm}>{action}</button></div></dialog>;
}

/** Runs an action, blocks a second start and shows how it ended. */
export function useAction(): { busy: boolean; result: ReactNode; run: (work: () => Promise<string | undefined>) => void; clear: () => void } {
  const [state, setState] = useState<{ busy: boolean; text: string; bad: boolean }>({ busy: false, text: '', bad: false });
  const alive = useRef(true);
  const running = useRef(false);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  return {
    busy: state.busy,
    result: <div role="status" className="result">{state.text && <span className={state.bad ? 'bad' : 'good'}>{state.text}</span>}</div>,
    clear: () => { setState({ busy: false, text: '', bad: false }); },
    run: (work) => {
      // State arrives with the next drawing, so two quick clicks would both see "not busy".
      if (running.current) return;
      running.current = true;
      setState({ busy: true, text: '', bad: false });
      work().then((text) => { if (alive.current) setState({ busy: false, text: text ?? '', bad: false }); }, (e: unknown) => { if (alive.current) setState({ busy: false, text: e instanceof Error ? e.message : 'That did not work.', bad: true }); }).finally(() => { running.current = false; });
    },
  };
}

export function saveFile(name: string, type: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url; a.download = name; a.click();
  setTimeout(() => { URL.revokeObjectURL(url); }, 60_000);
}
/** The day in the person's own time zone, as a date field expects it. */
export function localDay(at: number): string {
  const d = new Date(at);
  return [String(d.getFullYear()).padStart(4, '0'), String(d.getMonth() + 1).padStart(2, '0'), String(d.getDate()).padStart(2, '0')].join('-');
}
export const fileDate = (at = Date.now()): string => new Date(at).toISOString().slice(0, 10);
export const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;
