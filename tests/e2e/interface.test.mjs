// Behavior of the dashboard that a person relies on between its sections.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { strToU8, zipSync } from 'fflate';
import { launchChromium, launchFirefox, temp, until } from './harness.mjs';
import { answerPrompt, driver, manage } from './page.mjs';

// A place behind UTC shows mistakes in the conversion of days.
process.env.TZ = 'America/Los_Angeles';
const files = temp('files');
const file = (name, data) => { const p = path.join(files, name); writeFileSync(p, data); return p; };
const sample = file('sample.zip', zipSync({ 'manifest.json': strToU8('{"manifest_version":3,"name":"Sample","version":"1","permissions":["cookies"]}') }));
const broken = file('broken.zip', 'PK\u0003\u0004 no');

function suite(name, launch) {
  describe(name, () => {
    let b; let ui; let page; const ids = {};
    const heading = (text) => until(() => ui.evaluate((t) => document.querySelector('h1')?.textContent === t, text), { label: `heading "${text}"` });
    const overview = () => until(() => ui.evaluate(() => document.title.startsWith('Overview') && /every website$/.test(document.querySelector('h1')?.textContent ?? '')), { label: 'the overview' });
    const value = (field) => until(() => ui.has('field', field)).then(() => ui.evaluate((f) => [...document.querySelectorAll('input,select,textarea')].find((e) => [...(e.labels ?? [])].some((l) => l.textContent.trim() === f)).value, field));
    const sameCount = async () => {
      await ui.go('overview'); await overview();
      const [, number] = /(\d+|Nothing) (?:findings? )?needs? your review/.exec((await ui.text()).replace(/\s+/g, ' ')) ?? [];
      await ui.go('findings'); await heading('Findings');
      assert.equal(await ui.evaluate(() => document.querySelectorAll('.findings li').length), number === 'Nothing' ? 0 : Number(number));
      return number;
    };
    before(async () => {
      b = await launch(); const ext = await manage(b);
      ids.reader = await ext.install('reader'); ids.quiet = await ext.install('quiet');
      page = await b.open('dashboard.html'); ui = driver(b, page);
      await ui.go('permission-center'); await ui.click('Turn on extension access'); await answerPrompt(b, true); await ui.see('Extension access is on');
    });
    after(async () => { await b?.close(); });

    it('does not offer an approval policy before there is a list', async () => {
      await ui.go('policies'); await ui.click('New policy'); await ui.fill('Policy name', 'Approved'); await ui.click('Save policy');
      await ui.see('Refresh your extension list first');
    });
    it('shows the list after a refresh', async () => {
      await ui.go('extensions'); await ui.click('Refresh list'); await ui.see('Reader Helper');
      assert.equal(await sameCount(), '1');
    });
    it('moves the focus to the heading of a new section', async () => {
      await ui.go('findings'); await heading('Findings');
      await until(() => ui.evaluate(() => document.activeElement?.tagName === 'H1' && document.activeElement.textContent === 'Findings'), { label: 'focus on the heading' });
    });
    it('keeps notes of different extensions apart', async () => {
      await ui.go(`extensions/${encodeURIComponent(ids.reader)}`); await heading('Reader Helper'); await ui.fill('Your note', 'about the reader'); await ui.click('Save note'); await ui.see('Note saved');
      await ui.go(`extensions/${encodeURIComponent(ids.quiet)}`); await heading('Quiet Tool');
      assert.equal(await value('Your note'), '');
    });
    it('follows links to access relationships, and says when a target is gone', async () => {
      await ui.go(`access/${encodeURIComponent(`extension:${ids.reader}`)}`); await ui.see('reports "tabs" as granted');
      assert.equal(await value('Show'), `extension:${ids.reader}`);
      await ui.go(`access/${encodeURIComponent(`extension:${ids.quiet}`)}`);
      await until(async () => (await value('Show')) === `extension:${ids.quiet}`, { label: 'the other extension' });
      await ui.go('access/extension%3Agone'); await ui.see('no longer in the list');
    });
    it('keeps the day of an accepted risk, and refuses a day that is over', async () => {
      const day = (offset) => { const d = new Date(Date.now() + offset * 86_400_000); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
      const setDay = (v) => ui.evaluate((x) => { const e = document.querySelector('input[type=date]'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(e, x); e.dispatchEvent(new Event('input', { bubbles: true })); }, v);
      await ui.go('findings'); await until(() => ui.evaluate(() => { const l = document.querySelector('.findings a'); l?.click(); return Boolean(l); }));
      await ui.see('Recommended'); await ui.choose('Review status', 'Risk accepted'); await ui.fill('Reason for accepting', 'known');
      await setDay(day(-2)); await ui.click('Save review'); await ui.see('not over yet');
      await setDay(day(3)); await ui.click('Save review'); await ui.see('Review saved');
      const at = await ui.evaluate(() => location.hash.slice(2)); await ui.go('overview'); await overview(); await ui.go(at); await ui.see('Recommended');
      assert.equal(await ui.evaluate(() => document.querySelector('input[type=date]').value), day(3));
    });
    it('a policy editor keeps wrong text and confirms a saved one', async () => {
      await ui.go('policies'); await ui.click('New policy'); await ui.fill('Policy name', 'Tabs'); await ui.choose('Rule', 'Deny permissions'); await ui.fill('Permissions, one per line', 'tabs'); await ui.click('Save policy'); await ui.see('1 does not match');
      await ui.click('Edit as JSON'); const text = await value('Policy text for Tabs');
      await ui.fill('Policy text for Tabs', '{"wrong": 1}'); await ui.click('Check and save'); await ui.see('The policy');
      assert.equal(await value('Policy text for Tabs'), '{"wrong": 1}');
      await ui.fill('Policy text for Tabs', text.replace('"Tabs"', '"Tabs again"')); await ui.click('Check and save'); await ui.see('Policy saved'); await ui.see('Tabs again');
    });
    it('an exception covers a finding and says so', async () => {
      await ui.go('findings'); await ui.fill('Search findings', 'Tabs again'); await until(() => ui.evaluate(() => { const l = document.querySelector('.findings a'); l?.click(); return Boolean(l); }));
      await ui.fill('Reason for the exception', 'needed'); await ui.click('Add exception to "Tabs again"'); await ui.see('Exception saved'); await ui.see('A policy exception covers this');
      await ui.go('policies'); await ui.see('1 covered by an exception');
    });
    it('remembers a failed file while the person is elsewhere, and confirms a deletion', async () => {
      await ui.go('analysis'); await ui.file('Choose package or manifest files', broken); await ui.see('could not be analyzed');
      await ui.go('overview'); await overview(); await ui.go('analysis'); await ui.see('could not be analyzed');
      await ui.file('Choose package or manifest files', sample); await ui.click('Sample 1'); await ui.click('Delete this analysis'); await ui.click('Delete');
      await ui.see('Analysis deleted');
    });
    it('a file that is dropped beside the target does not replace the page', async () => {
      const kept = await ui.evaluate(() => ['dragover', 'drop'].map((t) => { const e = new Event(t, { bubbles: true, cancelable: true }); document.body.dispatchEvent(e); return e.defaultPrevented; }));
      assert.deepEqual(kept, [true, true]);
    });
    it('offers every kind of site access as a filter', async () => {
      await ui.go('extensions'); await heading('Extensions');
      const options = await ui.evaluate(() => [...document.querySelectorAll('select')].flatMap((s) => [...s.options].map((o) => o.textContent)));
      for (const o of ['Local files', 'This computer', 'Not understood']) assert.ok(options.includes(o), o);
    });
    it('counts what needs a review the same way everywhere', async () => { await sameCount(); });
    it('the map leads to an extension by keyboard, and its list names every ring', async () => {
      await ui.go('overview'); await overview(); await ui.see('1 extension can reach every website');
      const at = await ui.evaluate(() => { const a = document.querySelector('.map svg a[aria-label^="Reader Helper"]'); a.focus(); return document.activeElement === a && a.getAttribute('href'); });
      assert.equal(at, `#/extensions/${encodeURIComponent(ids.reader)}`);
      const rows = await ui.evaluate(() => [...document.querySelectorAll('.reach summary')].map((s) => s.textContent));
      assert.deepEqual(rows, ['Every website1', 'Some sites or files0', 'No website reported1']);
      if (b.family === 'chromium') await page.keyboard.press('Enter'); else await page.switchTo().activeElement().sendKeys('\uE007');
      await heading('Reader Helper');
    });
    if (name === 'firefox') it('refuses to work on the separate data of a container tab', async () => {
      const [first] = await b.driver.getAllWindowHandles();
      const r = await b.chrome(`const w = Services.wm.getMostRecentWindow('navigator:browser'); w.gBrowser.selectedTab = w.gBrowser.addTab(args[0], { userContextId: 1, triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal() }); return true;`, `${b.base}dashboard.html`);
      assert.equal(r, true);
      const other = await until(async () => (await b.driver.getAllWindowHandles()).find((h) => h !== first));
      await b.driver.switchTo().window(other); await ui.see('Open BrowserGuard in a normal tab');
      await b.driver.close(); await b.driver.switchTo().window(first);
      await ui.go('extensions'); await ui.see('Reader Helper');
    });
    it('reported no errors in the page', () => { if (page.problems) assert.deepEqual(page.problems, []); });
  });
}
if (process.env.BG_ONLY !== 'firefox') suite('chromium', launchChromium);
if (process.env.BG_ONLY !== 'chromium') suite('firefox', launchFirefox);
