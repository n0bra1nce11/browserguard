// The complete local workflow in a real browser with real, harmless extensions.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { strToU8, zipSync } from 'fflate';
import { launchChromium, launchFirefox, root, temp, until } from './harness.mjs';
import { answerPrompt, driver, manage } from './page.mjs';

const SECTIONS = { overview: 'Overview', extensions: 'Extensions', permissions: 'Permissions', analysis: 'Manifest and package analysis', access: 'Access relationships', posture: 'Browser security posture', findings: 'Findings', history: 'History', policies: 'Policies', reports: 'Reports', 'permission-center': 'Permission center', settings: 'Settings' };
const axe = readFileSync(path.join(root, 'node_modules/axe-core/axe.min.js'), 'utf8');
const files = temp('files');
const file = (name, data) => { const p = path.join(files, name); writeFileSync(p, data); return p; };

const manifest = (version, extra) => JSON.stringify({ manifest_version: 3, name: 'Imported <b>Sample</b>', version, permissions: ['storage'], background: { service_worker: 'bg.js' }, ...extra });
const code = `window.__ran = 1; fetch('https://tracker.invalid/a'); new Function('return 1')(); chrome.cookies.getAll({});`;
const v1 = file('sample-1.zip', zipSync({ 'manifest.json': strToU8(manifest('1.0')), 'bg.js': strToU8('chrome.storage.local.get();') }));
const v2 = file('sample-2.zip', zipSync({ 'manifest.json': strToU8(manifest('2.0', { permissions: ['storage', 'cookies'], host_permissions: ['<all_urls>'] })), 'bg.js': strToU8(code), 'page.html': strToU8('<img src="https://tracker.invalid/pixel"><script>window.__ran = 1</script>') }));
const broken = file('broken.zip', 'PK\u0003\u0004 this is not a real archive');
const plain = file('manifest.json', manifest('3.0', { content_scripts: [{ matches: ['https://*.example.com/*'], js: ['a.js'] }] }));

function workflow(name, launch) {
  describe(name, () => {
    let b; let ui; let ext; let page; let granted = 0; const installed = {};
    before(async () => {
      b = await launch(); ext = await manage(b);
      installed.reader = await ext.install('reader');
      page = await b.open('dashboard.html'); ui = driver(b, page);
      console.log(name, b.version);
    });
    after(async () => { await b?.close(); });

    it('shows no invented data before access is granted', async () => {
      await ui.see('Extension access is off');
      await ui.go('extensions'); await ui.see('No extension list yet');
      assert.doesNotMatch(await ui.text(), /Reader Helper/);
    });
    it('explains a permission before asking, and accepts "no"', async () => {
      await ui.go('permission-center'); await ui.see('What becomes accessible');
      await ui.click('Turn on extension access'); await answerPrompt(b, false);
      await ui.see('You did not allow it. Nothing changed.');
    });
    it('collects the list after the browser grants access', async () => {
      await ui.click('Turn on extension access'); await answerPrompt(b, true);
      await ui.see('Extension access is on');
      await ui.go('extensions'); await ui.click('Refresh list');
      await ui.see('Reader Helper');
    });
    it('finds and explains an extension', async () => {
      await ui.fill('Search extensions', 'nothing-like-this'); await ui.see('No extension matches');
      await ui.fill('Search extensions', 'reader'); await ui.click('Reader Helper');
      await ui.see('Every website'); await ui.see('Observed'); await ui.see('1.2.0');
      await ui.fill('Your note', 'Used by the support team'); await ui.click('Save note'); await ui.see('Note saved');
    });
    it('explains permissions across extensions', async () => { await ui.go('permissions'); await ui.see('tabs'); await ui.see('Reader Helper'); });
    it('monitors only after consent and records changes', async () => {
      await ui.go('permission-center'); await ui.click('Start monitoring'); await ui.see('Monitoring is on');
      // Listeners from before the grant do not last. An idle service restarts by itself after 30 seconds.
      if (Date.now() - granted < 20_000) await ui.see('when that service restarts');
      if (b.family === 'chromium') {
        await b.stopBackground(page); await page.reload(); await ui.see('Monitoring is on'); await ui.gone('when that service restarts');
      }
      installed.quiet = await ext.install('quiet');
      await ui.go('history'); await ui.see('Quiet Tool'); await ui.see('New in the list');
      await ext.remove(installed.quiet);
      await ui.see('The browser reported that this item was removed.');
    });
    it('analyzes packages without running them or using the network', async () => {
      const seen = b.requests?.length ?? 0;
      await ui.go('analysis'); await ui.file('Choose package or manifest files', v1);
      await ui.see('1 file analyzed'); await ui.file('Choose package or manifest files', v2); await ui.see('sample-2.zip');
      await ui.click('Imported <b>Sample</b> 2.0'); await ui.see('Function constructor'); await ui.see('https://tracker.invalid'); await ui.see('The code was not run');
      assert.equal(await ui.evaluate(() => window.__ran === undefined), true);
      for (const r of (b.requests ?? []).slice(seen)) assert.ok(r.startsWith(b.base) || r.startsWith('blob:') || r.startsWith('data:'), r);
    });
    it('compares two versions and survives a damaged file', async () => {
      await ui.go('analysis'); await ui.choose('Earlier package', 'Imported <b>Sample</b> 1.0 (sample-1.zip)'); await ui.choose('Later package', 'Imported <b>Sample</b> 2.0 (sample-2.zip)');
      await ui.click('Compare packages'); await ui.see('New required permissions'); await ui.see('cookies');
      await ui.file('Choose package or manifest files', broken); await ui.see('could not be analyzed');
      await ui.file('Choose package or manifest files', plain); await ui.see('3.0');
    });
    it('shows access relationships with an equivalent list', async () => {
      await ui.go('access'); await ui.see('Reader Helper'); await ui.see('The browser reports access to');
      assert.equal(await ui.evaluate(() => document.querySelectorAll('.graph canvas').length > 0), true);
      await ui.choose('Show', 'Reader Helper'); await ui.see('reports "tabs" as granted');
    });
    it('reviews a finding, and an accepted risk needs a reason', async () => {
      await ui.go('findings'); await ui.fill('Search findings', 'Reader Helper');
      await until(() => ui.evaluate(() => { const l = document.querySelector('.findings a'); if (l) l.click(); return l !== null; }));
      await ui.see('Recommended'); await ui.choose('Review status', 'Risk accepted'); await ui.click('Save review');
      await ui.see('Give a reason'); await ui.fill('Reason for accepting', 'Needed for reading mode'); await ui.click('Save review'); await ui.see('Review saved');
    });
    it('checks a policy that the person wrote', async () => {
      await ui.go('policies'); await ui.click('New policy'); await ui.fill('Policy name', 'No tab access'); await ui.choose('Rule', 'Deny permissions');
      await ui.fill('Permissions, one per line', 'tabs'); await ui.click('Save policy');
      await ui.see('No tab access'); await ui.see('1 does not match');
      await ui.go('posture'); await ui.see('No tab access'); await ui.see('Cannot be checked');
    });
    it('exports reports that hide details by default', async () => {
      await ui.go('reports'); await ui.see('Left out of this report');
      const text = await ui.evaluate(() => document.querySelector('.preview').textContent);
      assert.match(text, /Reader Helper/); assert.doesNotMatch(text, /support team|Needed for reading mode/);
      assert.ok(!text.includes(installed.reader));
      for (const kind of ['HTML', 'Markdown', 'CSV', 'JSON']) assert.ok(await ui.has('button', `Download ${kind}`), kind);
    });
    it('has no accessibility violations in any section, in both themes and at phone width', async () => {
      const problems = [];
      for (const theme of ['Light', 'Dark']) {
        await ui.go('settings'); await ui.choose('Theme', theme); await until(() => ui.evaluate((t) => document.documentElement.dataset.theme === t, theme.toLowerCase()));
        for (const [id, title] of Object.entries(SECTIONS)) {
          await ui.go(id); await until(() => ui.evaluate((t) => document.title === `${t} · BrowserGuard` && document.querySelector('h1') !== null, title), { label: title });
          if (b.family === 'chromium') await page.evaluate(axe); else await page.executeScript(axe);
          const found = await ui.evaluate(async () => (await window.axe.run(document, { resultTypes: ['violations'] })).violations.map((v) => `${v.id}: ${v.nodes.slice(0, 3).map((n) => `${n.target} ${n.any[0]?.message ?? ''}`).join(' | ')}`));
          for (const f of found.failed ? [found.failed] : found) problems.push(`${theme} ${id} ${f}`);
        }
      }
      await ui.size(b.family === 'chromium' ? 390 : 500, 800);
      for (const id of Object.keys(SECTIONS)) {
        await ui.go(id); await new Promise((r) => { setTimeout(r, 150); });
        const over = await ui.evaluate(() => document.documentElement.scrollWidth - innerWidth);
        if (over > 1) problems.push(`${id} is ${over}px too wide at phone width`);
      }
      await ui.size(1280, 860);
      assert.deepEqual(problems, []);
    });
    it('backs up, deletes and restores', async () => {
      await ui.go('settings');
      const backup = await ui.evaluate(() => new Promise((resolve) => { // reads the file the page offers
        const original = URL.createObjectURL; URL.createObjectURL = (blob) => { blob.text().then(resolve); URL.createObjectURL = original; return original.call(URL, blob); };
        [...document.querySelectorAll('button')].find((e) => e.textContent === 'Download backup').click();
      }));
      assert.equal(JSON.parse(backup).format, 'browserguard.backup/1');
      await ui.click('Delete all data'); await ui.see('cannot be undone'); await ui.click('Delete everything'); await ui.see('All data was deleted');
      await ui.go('extensions'); await ui.see('No extension list yet');
      await ui.go('settings'); await ui.file('Choose a backup file', file('backup.json', backup)); await ui.see('Replace all data'); await ui.click('Replace all data'); await ui.see('Backup restored');
      await ui.go('extensions'); await ui.see('Reader Helper');
      await ui.go('settings'); await ui.file('Choose a backup file', file('bad.json', '{"format":"x"}')); await ui.see('not restored');
    });
    it('shows a summary in the popup', async () => {
      if (b.family === 'chromium') { const p = await b.open('popup.html'); const u = driver(b, p); await u.see('Last list'); await u.see('need your review'); assert.deepEqual(p.problems, []); await p.close(); }
      else { await b.open('popup.html'); await ui.see('Last list'); await ui.see('need your review'); await b.open('dashboard.html'); }
    });
    it('keeps working honestly after access is turned off', async () => {
      await ui.go('permission-center'); await ui.click('Turn off extension access'); await ui.see('Extension access is off');
      await ui.go('extensions'); await ui.see('Reader Helper'); await ui.see('not up to date');
      const granted = await ui.evaluate(() => (globalThis.browser ?? globalThis.chrome).permissions.getAll().then((p) => p.permissions));
      assert.ok(!granted.includes('management'));
    });
    it('reported no errors in the page', () => { if (page.problems) assert.deepEqual(page.problems, []); });
  });
}
if (process.env.BG_ONLY !== 'firefox') workflow('chromium', launchChromium);
if (process.env.BG_ONLY !== 'chromium') workflow('firefox', launchFirefox);
