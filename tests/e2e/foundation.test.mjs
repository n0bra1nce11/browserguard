import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { launchChromium, launchFirefox, until } from './harness.mjs';

describe('chromium', () => {
  let b;
  before(async () => { b = await launchChromium(); });
  after(async () => { await b?.close(); });
  it('loads the package and runs the engine in the background and in a worker', async () => {
    const page = await b.open('dashboard.html');
    const bg = JSON.parse(await until(async () => { const t = await page.locator('#background').textContent(); return t !== 'loading' && t; }));
    assert.equal(bg.ok, true, JSON.stringify(bg));
    assert.deepEqual(bg.value.permissions, { management: 'not_granted', notifications: 'not_granted', alarms: 'not_granted' });
    const worker = JSON.parse(await until(async () => { const t = await page.locator('#worker').textContent(); return t !== 'loading' && t; }));
    assert.equal(worker.ok.rulesetVersion, '1.0.0');
    assert.deepEqual(page.problems, []);
    console.log('chromium', b.version);
  });
  it('starts with only its approved permissions', async () => {
    const page = await b.open('popup.html');
    assert.deepEqual(await page.evaluate(() => chrome.permissions.getAll()), { origins: [], permissions: ['storage'] });
  });
  it('blocks string evaluation and remote requests', async () => {
    const page = await b.open('popup.html');
    const r = await page.evaluate(async () => ({ fetch: await fetch('https://example.com/').then(() => 'allowed', () => 'blocked'), inline: await new Promise((resolve) => { const s = document.createElement('script'); s.textContent = 'window.pwned = 1'; document.body.append(s); resolve(window.pwned ? 'ran' : 'blocked'); }) }));
    assert.deepEqual(r, { fetch: 'blocked', inline: 'blocked' });
  });
});

describe('firefox', () => {
  let b;
  before(async () => { b = await launchFirefox(); });
  after(async () => { await b?.close(); });
  it('loads the package and runs the engine in the background and in a worker', async () => {
    const d = await b.open('dashboard.html');
    const text = (id) => until(async () => { const t = await d.executeScript(`return document.getElementById('${id}')?.textContent`); return t && t !== 'loading' && t; });
    const bg = JSON.parse(await text('background'));
    assert.equal(bg.ok, true, JSON.stringify(bg));
    assert.deepEqual(bg.value.permissions, { management: 'not_granted', notifications: 'not_granted', alarms: 'mandatory' });
    assert.equal(JSON.parse(await text('worker')).ok.rulesetVersion, '1.0.0');
    console.log('firefox', b.version);
  });
  it('starts with only its approved permissions', async () => {
    const d = await b.open('popup.html');
    const p = await d.executeAsyncScript('const done = arguments[0]; browser.permissions.getAll().then(done)');
    assert.deepEqual([...p.permissions].sort(), ['alarms', 'storage']);
    assert.deepEqual(p.origins, []);
  });
  it('blocks remote requests', async () => {
    const d = await b.open('popup.html');
    assert.equal(await d.executeAsyncScript("const done = arguments[0]; fetch('https://example.com/').then(() => done('allowed'), () => done('blocked'))"), 'blocked');
  });
});
