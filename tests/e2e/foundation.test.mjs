import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { launchChromium, launchFirefox } from './harness.mjs';

describe('chromium', () => {
  let b;
  before(async () => { b = await launchChromium(); });
  after(async () => { await b?.close(); });
  it('answers from the background with no access at first', async () => {
    const page = await b.open('dashboard.html');
    const r = await page.evaluate(() => chrome.runtime.sendMessage({ v: 1, op: 'status' }));
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.deepEqual(r.value.permissions, { management: 'not_granted', notifications: 'not_granted', alarms: 'not_granted' });
    assert.equal((await page.evaluate(() => chrome.runtime.sendMessage({ v: 1, op: 'eval', code: '1' }))).code, 'bad_request');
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
  it('answers from the background with no access at first', async () => {
    const d = await b.open('dashboard.html');
    const r = await d.executeAsyncScript("const done = arguments[0]; browser.runtime.sendMessage({ v: 1, op: 'status' }).then(done)");
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.deepEqual(r.value.permissions, { management: 'not_granted', notifications: 'not_granted', alarms: 'mandatory' });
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
