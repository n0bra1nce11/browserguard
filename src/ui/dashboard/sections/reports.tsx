import { useMemo, useState } from 'react';
import { type Assessment, buildAssessment, parseAssessment } from '../../../reports/assessment.ts';
import { extensionsCsv, toHtml, toMarkdown } from '../../../reports/formats.ts';
import { when } from '../../../shared/words.ts';
import { Check, Empty, FilePicker, fileDate, Notice, Page, saveFile, useAction } from '../../components/parts.tsx';
import { useApp } from '../context.tsx';

export function Reports() {
  const { data } = useApp();
  const [hosts, setHosts] = useState(false);
  const [identifiers, setIdentifiers] = useState(false);
  const [notes, setNotes] = useState(false);
  const [imported, setImported] = useState<{ name: string; assessment: Assessment } | null>(null);
  const [opened] = useState(() => Date.now());
  const action = useAction();
  const { snapshot, findings, reviews, changes, coverage } = data;
  const siteNames = data.access.hosts;
  const report = useMemo(() => buildAssessment({ snapshot, findings, reviews: [...reviews.values()], changes, coverage, hosts: siteNames }, { hosts, identifiers, notes }, opened), [snapshot, findings, reviews, changes, coverage, siteNames, hosts, identifiers, notes, opened]);
  const save = (ext: string, type: string, write: (a: Assessment) => string) => { const text = write({ ...report, createdAt: Date.now() }); saveFile(`browserguard-assessment-${fileDate()}.${ext}`, type, text); };
  return <Page title="Reports" intro="Files for sharing or keeping. Each report shows what it leaves out.">
    {!snapshot ? <Empty title="Nothing to report yet"><p>A report needs an extension list. Turn on extension access and refresh the list first.</p></Empty> : <>
      <section><h2>What to include</h2>
        <fieldset><legend>Left out unless you choose them</legend>
          <Check label="Site names in permissions and evidence" checked={hosts} onChange={setHosts} />
          <Check label="Extension identifiers" checked={identifiers} onChange={setIdentifiers} />
          <Check label="Your notes and reasons" checked={notes} onChange={setNotes} />
        </fieldset>
        <p>Extension names, versions and permissions are always included. They can show which services you use, so choose who gets the file.</p>
      </section>
      <section><h2>Download</h2><div className="actions">
        <button type="button" className="primary" onClick={() => { save('html', 'text/html', toHtml); }}>Download HTML</button>
        <button type="button" onClick={() => { save('md', 'text/markdown', toMarkdown); }}>Download Markdown</button>
        <button type="button" onClick={() => { save('csv', 'text/csv', extensionsCsv); }}>Download CSV</button>
        <button type="button" onClick={() => { save('json', 'application/json', (a) => JSON.stringify(a, null, 2)); }}>Download JSON</button></div>
        <p className="muted">HTML and Markdown are for reading. CSV holds the extension list. JSON holds the evidence and can be opened below.</p></section>
      <section><h2>Preview</h2><pre className="preview" tabIndex={0} aria-label="Report preview">{toMarkdown(report)}</pre></section>
    </>}
    <section><h2>Open an assessment</h2><p>Open a JSON assessment from BrowserGuard. It is only shown here and does not mix with your own data.</p>
      <FilePicker label="Choose an assessment file" accept=".json" onFiles={([file]) => { if (file) action.run(async () => { setImported(null); if (file.size > 20 * 1024 * 1024) throw new Error('The file is too large.'); setImported({ name: file.name, assessment: parseAssessment(await file.text()) }); return undefined; }); }} />
      {action.result}
      {imported && <><Notice>{imported.name}, created {when(imported.assessment.createdAt)}. BrowserGuard cannot check who made this file or whether its content is true.</Notice><pre className="preview" tabIndex={0} aria-label="Opened assessment">{toMarkdown(imported.assessment)}</pre></>}
    </section>
  </Page>;
}
