// What happens when the browser stops the background context, or closes.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { launchChromium, launchFirefox, root, sleep } from './harness.mjs';
import { answerPrompt, driver, manage } from './page.mjs';

const start = async (b) => {
  const page = await b.open('dashboard.html'); const ui = driver(b, page);
  await ui.go('permission-center'); await ui.click('Turn on extension access'); await answerPrompt(b, true); await ui.see('Extension access is on');
  await ui.click('Start monitoring'); await ui.see('Monitoring is on');
  await ui.go('extensions'); await ui.see('This extension'); // the first list is stored
  return { page, ui };
};
if (process.env.BG_ONLY !== 'firefox') describe('chromium', () => {
  it('wakes for an event after the worker stopped', async () => {
    const b = await launchChromium();
    try {
      const { page, ui } = await start(b); const ext = await manage(b);
      await b.stopBackground(page); await page.reload(); await ui.gone('when that service restarts');
      await b.stopBackground(page);
      const id = await ext.install('quiet'); await ui.go('history'); await ui.see('Quiet Tool');
      await b.stopBackground(page); await ext.remove(id); await ui.see('The browser reported that this item was removed.');
    } finally { await b.close(); }
  });
  it('records the time while the browser was closed, and finds what changed', async () => {
    const profile = mkdtempSync(path.join(tmpdir(), 'browserguard-restart-'));
    try {
      let b = await launchChromium({ profile, keepProfile: true });
      await start(b); await b.close(); await sleep(1500);
      b = await launchChromium({ profile, keepProfile: true, extensions: [path.join(root, 'dist/chromium'), path.join(root, 'tests/fixtures/extensions/quiet')] });
      try {
        const ui = driver(b, await b.open('dashboard.html')); await ui.go('history'); await ui.see('Quiet Tool');
        await ui.see('The browser was closed or BrowserGuard was turned off for some of this time.');
      } finally { await b.close(); }
    } finally { rmSync(profile, { recursive: true, force: true }); }
  });
});
if (process.env.BG_ONLY !== 'chromium') describe('firefox', () => {
  it('wakes for an event after the event page stopped, and records a gap when it was turned off', async () => {
    const b = await launchFirefox();
    try {
      const { ui } = await start(b); const ext = await manage(b);
      await b.driver.get('about:blank'); await sleep(4500);
      const background = () => b.chrome("const p = Cu.getGlobalForObject(Services).WebExtensionPolicy.getByID('browserguard@n0bra1nce11.github.io'); return p.extension.backgroundState;");
      assert.notEqual(await background(), 'running');
      const id = await ext.install('quiet'); await b.open('dashboard.html'); await ui.go('history');
      await ui.see('Quiet Tool'); await ui.see('Between'); // no listener lasted, so comparing the lists found it
      await b.driver.get('about:blank'); await sleep(4500); assert.notEqual(await background(), 'running');
      await ext.remove(id); await sleep(500); // now a listener exists, and the event starts the page again
      await b.open('dashboard.html'); await ui.go('history'); await ui.see('The browser reported that this item was removed.');
      await b.driver.get('about:blank');
      await b.chrome("const { AddonManager } = ChromeUtils.importESModule('resource://gre/modules/AddonManager.sys.mjs'); const a = await AddonManager.getAddonByID('browserguard@n0bra1nce11.github.io'); await a.disable(); await new Promise((r) => w(r)); await a.enable(); function w(r) { const t = Cc['@mozilla.org/timer;1'].createInstance(Ci.nsITimer); t.initWithCallback(r, 1500, 0); globalThis.keep = t; } return true;");
      await b.open('dashboard.html'); await ui.go('history'); await ui.see('The browser was closed or BrowserGuard was turned off for some of this time.');
    } finally { await b.close(); }
  });
});
